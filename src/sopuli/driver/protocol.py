"""The driver interface (P1), for UC-1 and UC-2.

P1's rule is that every operation touching a database goes through this
interface, no command contains vendor SQL, and Oracle's shape does not leak
into what is written here. This module is that interface; nothing in it imports
a database client, and it is imported on every run including the ones that never
connect.

Deliberately a :class:`~typing.Protocol` rather than a base class, for the reason
:mod:`sopuli.store.protocol` gives: an implementation should not have to import
this in order to satisfy it. The Oracle driver is written against ``oracledb``
and checked against this by mypy, which keeps the interface a description of
what the commands need rather than a place to put shared code.

**This file refines P1's sketch in the ways below.** Each is a refinement, not
a disagreement. ``00-principles.md`` P1 records them too, because the sketch
there is the specification and this is the code.

*The session carries the operations.* P1 threads a session through every call,
which is C. Two things push the other way: capabilities are cached **per
session** (invariant 3), so a flat interface would need a cache keyed on a
connection -- which is this object with extra steps -- and ``capabilities()``
in the sketch takes no argument at all, which cannot be right for an estate
where twenty-one PDBs answer differently.

*``capabilities()`` folded into* :meth:`Session.scope`. Both are observed at one
moment, from one connection, and cached together; the run document already
prints them as one ``scope`` object. Two calls would mean two caches and a merge
at the output layer.

*``user_exists`` is* ``describe_user(...) is not None``. A caller that asks
whether an account exists asks what it is in the next breath, and UC-1 §5 step 3
is one step, not two. Keeping both would be one round trip spent on a question
the second call answers anyway.

*``opts`` is* :class:`AccountAttributes`, *and it is an argument of its own.*
The sketch's ``set_password(..., opts)`` is where UC-1 §5's opt-in attributes
would go. They are a separate call, :meth:`Session.apply_attributes`, because
§5 requires each attribute to be *reported as a separate change*: a password set
that also unlocked would be one ``ChangeResult`` describing two mutations. The
sketch's warning was about the shape, and that is kept: one typed field per
attribute, never a bag. An untyped bag would accept a misspelled
``container_clase: ALL`` and silently do nothing, which is the failure
``01-configuration.md`` §10 exists to prevent.

**UC-1 §5's attribute list is closed**: unlock and profile assignment.
``PASSWORD_EXPIRE`` handling and tablespaces belong to other use cases
(decisions #302 and #303). The first is not an operation this use case has. The
second is provisioning's, since assigning a tablespace moves no existing segment.
A new field on :class:`AccountAttributes` is a decision, not an implementation
detail.

:meth:`Session.verify_password` takes a ``method``. ``login`` logs in. ``hash``
reproduces the ``T:`` verifier in ``SYS.USER$.SPARE4`` client-side and compares
it, with no login attempt. ``both`` does the comparison and then logs in. The
releases on which the verifier reproduces are the ``06_verifier_reproduce.sql``
rows of ``docs/measurements.md``. Only
the ``12C`` verifier is compared: an account without one fails at plan time
(invariant 4) rather than falling back to a weaker verifier.
:data:`OFFLINE_VERIFY` gates ``hash`` and ``both``, UC-1 §7's ``LCOUNT`` guard,
and the ``PTIME`` fallback for :attr:`UserState.password_changed_at`, because all
of them read ``SYS.USER$``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from sopuli.config.model import ExpandedTarget, Runtime
from sopuli.exit_codes import ExitCode
from sopuli.passwords import ByteLimit
from sopuli.secrets import Secret
from sopuli.settings.registry import DEFAULT_CONNECT_TIMEOUT_S, NO_QUERY_TIMEOUT
from sopuli.sql.values import JsonValue

if TYPE_CHECKING:
    # Imported for the annotations only: `sopuli.sql.statement` reaches
    # `sopuli.safety`, which imports this module.
    from sopuli.provision import Action, Desired, Observed
    from sopuli.sql.guard import RowGuard
    from sopuli.sql.statement import Statement

# ------------------------------------------------------------- capabilities ---
#
# P1's table, spelled once. A driver reports what it found; a command that needs
# an absent one refuses at plan time naming the capability and the target
# (invariant 4), which is what `require_capability` below is for.
#
# These are strings rather than an enum because they cross two boundaries that
# are already strings: the run document's `scope.capabilities`, and a test that
# declares what it needs (`04-testing.md` §3). A name is the contract.

#: The session holds ``ALTER USER`` **granted commonly**, which is what altering
#: a ``C##`` user with ``CONTAINER=ALL`` requires.
#:
#: A privilege, not a place. Where the session is standing is :attr:`Scope.type`.
#: The two are separate questions (decision #195): one probe cannot answer both.
#: Oracle distinguishes the two failures itself -- ``ORA-01031`` for a session
#: that lacks the common grant, ``ORA-65040`` for one that holds it and is in a
#: PDB.
COMMON_USERS = "common_users"

#: Two passwords valid during a grace window. Oracle: 19.12+ / 21c+.
PASSWORD_ROLLOVER = "password_rollover"

#: A password can be verified against a stored hash without a login attempt.
#: Oracle: needs the optional ``READ ON SYS.USER$`` grant, which is **not**
#: part of the default install (decision P2). It gates ``--method hash`` and ``both``,
#: UC-1 §7's ``LCOUNT`` guard, and the ``PTIME`` fallback.
OFFLINE_VERIFY = "offline_verify"

#: The tool can read password profile parameters. Note *read*: the tool never
#: alters a profile (Q4). It reports the DDL for an operator to run.
PROFILE_MANAGEMENT = "profile_management"

#: The server may reject a generated password -- Oracle's ``PASSWORD_REUSE_*``
#: and verify function. What makes UC-1 §4's bounded regeneration necessary.
PASSWORD_REUSE_POLICY = "password_reuse_policy"

#: The server takes the password value the driver computes on the client
#: (invariant 15). Reported by the MariaDB driver only, and only where no
#: password validation plugin refuses that value: while one is loaded and
#: `strict_password_validation` is ON, MariaDB refuses every value with a
#: plain 1396 (`sql/mariadb/12_password_check_probe.py`, #1310).
PASSWORD_VALUE = "password_value"


def password_value_hint(checks: tuple[str, ...] = ()) -> str:
    """The hint for a target without :data:`PASSWORD_VALUE`, given at plan
    time and by the driver alike (#1310). ``checks`` names the plugins where
    the caller read them; the plan's scope does not carry them."""
    fix = (
        "A DBA can set strict_password_validation=OFF, which leaves the plugin checking "
        "passwords sent in clear, or unload the plugin (02-mariadb-privileges.md §6)"
    )
    if checks:
        return (
            f"the server has {', '.join(checks)} active and strict_password_validation "
            f"ON, so it refuses the password value the tool computes, which it cannot "
            f"check. {fix}"
        )
    return (
        "either a password validation plugin is active and strict_password_validation is "
        "ON, so the server refuses the password value the tool computes, or the tool "
        "account could not read those settings. `doctor --check-privileges` says which. "
        f"{fix}"
    )


#: Force expiry, or end a rollover window early.
EXPIRE_PASSWORD = "expire_password"

#: Set a new password that must be changed at the next login, which UC-2's
#: seen reset needs (#1554, Q8). Every product that reports
#: :data:`EXPIRE_PASSWORD` reports this too. SQL Server reports only this:
#: ``MUST_CHANGE`` comes only with a new password, so it cannot expire the
#: password a login has.
EXPIRE_ON_RESET = "expire_on_reset"

#: Why a credential is neither staged nor applied for an account whose
#: :attr:`UserState.pending_must_change` is set, and how to clear it (#1594).
MUST_CHANGE_PENDING = (
    "the login must change its password at its next login (MUST_CHANGE), and until it "
    "does the server refuses CHECK_POLICY = OFF, so it cannot take a password value. Let "
    "the owner log in and change it, or clear it by hand with ALTER LOGIN ... WITH "
    "PASSWORD = ... without MUST_CHANGE"
)

#: The hint for a seen reset on a target without :data:`EXPIRE_ON_RESET`,
#: given at plan time and by a driver alike (#1201, #1554).
SEEN_NEEDS_EXPIRY = (
    "the seen path expires the password so that the copy the DBA saw stops working "
    "at the owner's first login (UC-2 §1), and this target cannot expire one; use an "
    "unseen delivery method"
)

#: The hint for `account expire-password` on a target without
#: :data:`EXPIRE_PASSWORD`, given at plan time and by a driver alike (#1201).
EXPIRY_UNAVAILABLE = (
    "this target cannot make an account change its password at its next login; "
    "hand the owner a new password with an unseen `account reset-password`, or end "
    "the account with `account suspend`"
)

#: What `account reset-password --keep-rollover` names as the missing
#: capability on a MySQL or MariaDB server, given at plan time and by the
#: driver alike (#1225, decision 2; #1272).
KEEP_ROLLOVER = "--keep-rollover"

#: What `account reset-password` names as the missing capability on the
#: seen path where the policy can draw a character the server keeps part of
#: in clear: on SQL Server, ``'`` (#1601).
SEEN_RESET_QUOTE = "seen_reset_quote"

#: Its hint on MySQL.
KEPT_WINDOW_UNREADABLE = (
    "a reset on a MySQL server discards the old password: a password kept with "
    "RETAIN CURRENT PASSWORD cannot be read back, so nothing could say when the "
    "window ends. Drop --keep-rollover"
)

#: Its hint on MariaDB, where a rollover is a second method joined by ``OR``
#: (#1267, decision 3).
KEPT_WINDOW_UNREADABLE_MARIADB = (
    "a reset on a MariaDB server sets one login method, which ends a second one: "
    "a rollover's second method, joined by OR, cannot be read back, so nothing "
    "could say when the window ends. Drop --keep-rollover"
)

#: Lock state can be read and set.
ACCOUNT_LOCK_STATE = "account_lock_state"

#: Which roles exist can be read, which is what tells a misspelled ``role:``
#: predicate from one that matches nobody (UC-2 §2). Oracle: ``SELECT ON
#: SYS.DBA_ROLES``, in §2's grant set. A service account without that grant
#: reports it absent, and `account list` refuses a role predicate there at plan
#: time rather than calling a real role misspelled.
ROLE_LOOKUP = "role_lookup"

#: The session may create an account, which UC-4's `user apply` needs for an
#: account the target does not have. Oracle: ``CREATE USER`` in
#: ``SESSION_PRIVS``, held directly or through a role. PostgreSQL:
#: ``CREATEROLE`` on ``current_user``. MySQL: ``CREATE USER`` in ``SHOW
#: GRANTS``, held directly or through an active role.
ACCOUNT_CREATION = "account_creation"

#: The session may grant and revoke any role. Oracle: ``GRANT ANY ROLE`` in
#: ``SESSION_PRIVS``. MySQL: ``ROLE_ADMIN`` in ``SHOW GRANTS``. Without it,
#: `user apply` needs ``ADMIN OPTION`` on each role it grants or revokes, which
#: is read per role at plan time (UC-4 §7.1, §7.3). PostgreSQL never reports
#: it, so ``ADMIN OPTION`` is always read (UC-4 §7.2).
ROLE_ADMIN = "role_admin"

#: The session may change another account, which UC-4's `user apply` needs for
#: an existing account's default roles and attributes. Oracle: ``ALTER USER``
#: in ``SESSION_PRIVS``, held directly or through a role. MySQL: ``CREATE
#: USER``, which ``SET DEFAULT ROLE`` on another account needs (UC-4 §7.3).
ACCOUNT_ALTERATION = "account_alteration"

#: Every capability P1 names. ``tests/driver/test_protocol.py`` checks this
#: against the table in ``00-principles.md`` itself, so a capability added to the
#: document and not to the code -- or the reverse -- fails rather than drifts.
CAPABILITIES = frozenset(
    {
        COMMON_USERS,
        PASSWORD_ROLLOVER,
        OFFLINE_VERIFY,
        PROFILE_MANAGEMENT,
        PASSWORD_REUSE_POLICY,
        EXPIRE_PASSWORD,
        EXPIRE_ON_RESET,
        ACCOUNT_LOCK_STATE,
        ROLE_LOOKUP,
        PASSWORD_VALUE,
        ACCOUNT_CREATION,
        ROLE_ADMIN,
        ACCOUNT_ALTERATION,
    }
)


# ------------------------------------------------------------------ scopes ---

#: What the driver found the connection to be. The run document has typed this
#: since it was written. ``config/targets.py`` accepts the Oracle words as
#: ``oracle.scope`` -- so the word a file *asserts* and the word the tool
#: *reports* are the same word, and a mismatch between them needs no translation
#: to explain (``01-configuration.md`` §3a). :data:`CLUSTER` is PostgreSQL's
#: and :data:`SERVER` MySQL's, and a file asserts neither: such a target is
#: always the whole cluster or server.
SCOPE_TYPES = (
    "non_cdb",
    "cdb_root",
    "pdb",
    "app_root",
    "app_pdb",
    "cluster",
    "server",
    "unknown",
)

#: A PostgreSQL cluster. Every role belongs to the whole cluster, so there is no
#: container.
CLUSTER = "cluster"

#: A MySQL server. Every account belongs to the whole server, so there is no
#: container.
SERVER = "server"

#: Observation-only, and the one scope a config file may never claim. A driver
#: that cannot tell says so; a file that said so would be asserting nothing.
UNKNOWN = "unknown"


# -------------------------------------------------------------- encryption ---

#: The connection is TLS.
ENCRYPTION_TLS = "tls"

#: The connection uses the product's own network encryption. For Oracle this is
#: Native Network Encryption (NNE).
ENCRYPTION_NATIVE = "native"

#: The connection is not encrypted. A password the tool sends in DDL crosses the
#: network in clear.
ENCRYPTION_NONE = "none"

#: The run document's ``scope.encryption.method``. :data:`UNKNOWN` means the
#: driver could not tell, which is not the same answer as
#: :data:`ENCRYPTION_NONE`.
ENCRYPTION_METHODS = (ENCRYPTION_TLS, ENCRYPTION_NATIVE, ENCRYPTION_NONE, UNKNOWN)


@dataclass(frozen=True)
class Encryption:
    """Whether a connection is encrypted on the wire, and by what.

    ``protocol`` is the transport the session reports, such as ``tcp`` or
    ``tcps``, or ``None`` where the driver did not read one. ``algorithm`` is set
    only for :data:`ENCRYPTION_NATIVE`, where the session names it.

    ``hint`` is what an operator can do about an answer of :data:`ENCRYPTION_NONE`
    or :data:`UNKNOWN`, or why the driver could not tell, in the product's own
    words, such as the grant that would let it tell. It is ``None`` for an
    encrypted connection.
    """

    method: str = UNKNOWN
    algorithm: str | None = None
    protocol: str | None = None
    hint: str | None = None


# ---------------------------------------------------------------- auditing ---


@dataclass(frozen=True)
class AuditCoverage:
    """Whether the database audits the DBA's routes to acting as one person.

    UC-2 §1 and H10. ``audited`` is ``True`` where enabled audit policies record
    the person's logons and every user's ``ALTER USER``, ``False`` where they
    certainly do not, and ``None`` where the driver could not tell. ``None`` is
    the run document's ``"unknown"``, and a driver never answers ``False`` for
    something it could not read.

    ``detail`` says why, in the product's own words: which policies cover the two
    actions, which action nothing covers, or what stopped the driver from telling.
    """

    audited: bool | None
    detail: str


# ------------------------------------------------------------ verification ---

VERIFY_LOGIN = "login"
VERIFY_HASH = "hash"
VERIFY_BOTH = "both"
VERIFY_NONE = "none"

#: The run document's ``verification.method``. ``login`` is what `check` defaults
#: to, unconditionally (Q1). The Oracle driver honours ``hash`` by comparing the
#: stored 12C verifier, and ``both`` by comparing first and logging in only if
#: that passed. A driver that cannot honour a method refuses it rather than
#: doing another.
VERIFY_METHODS = (VERIFY_LOGIN, VERIFY_HASH, VERIFY_BOTH, VERIFY_NONE)

#: UC-1 §7 mitigation 2's default ``--lockout-margin``: two attempts of headroom
#: left untouched. Here rather than in a driver because the verbs offer the
#: option; a driver whose product has no lockout ignores it.
DEFAULT_MARGIN = 2

PASS = "pass"
FAIL = "fail"
SKIPPED = "skipped"
UNAVAILABLE = "unavailable"
#: After a change only, and weaker than ``pass``: the server's record of the
#: password's last change is no earlier than its clock just before the tool's
#: statement, and no client logged in with the password.
#: MySQL, for an account no login can reach (#1223).
STORED = "stored"

#: The run document's ``verification.result``. ``skipped`` and ``unavailable``
#: are not the same answer and the difference matters at 03:00: *we chose not to
#: try* (the lockout margin, UC-1 §7 mitigation 2) versus *we could not*.
VERIFY_RESULTS = (PASS, FAIL, SKIPPED, UNAVAILABLE, STORED)

#: What :meth:`Session.set_password` does with the password the account had.
#: Only a driver whose product keeps a second password on request acts on it:
#: MySQL, with ``RETAIN CURRENT PASSWORD`` and ``DISCARD OLD PASSWORD``
#: (#1224). On Oracle the profile opens a window, and PostgreSQL has none, so
#: those drivers ignore it.
#:
#: ``retain``: the old password keeps working beside the new one, until
#: ``creds finish-rollover``. ``keep``: whatever is retained stays retained.
#: ``discard``: only the new password works.
OLD_RETAIN = "retain"
OLD_KEEP = "keep"
OLD_DISCARD = "discard"
OLD_PASSWORD_MODES = (OLD_RETAIN, OLD_KEEP, OLD_DISCARD)


# -------------------------------------------------------------- attributes ---

#: Unlock an account that is locked (UC-1 §5).
#:
#: **The run document's own ``action_kind`` word**, and deliberately not a second
#: vocabulary translated into it at the output layer. The verification results
#: above set the precedent: what a driver reports about a step is what the
#: document calls that step, so a driver adding an attribute cannot forget to
#: teach a renderer about it. `03-json-output.md` §9 has the enum.
ACCOUNT_UNLOCK = "account_unlock"

#: Assign the account to the profile the policy names (UC-1 §5).
#:
#: **The generic kind, and deliberately so.** ``account_unlock`` has a kind of
#: its own because unlocking is a distinct *operation* a reader looks for.
#: Assigning a profile is exactly *an attribute was set*, which is what this enum
#: value means. The detail names the attribute and both profiles, so attributes
#: that share this kind stay as readable as §5 asks. A kind per attribute would
#: cost a schema bump each time, on a contract consumers branch on.
ATTRIBUTE_SET = "attribute_set"

#: Suspend an account: ``ALTER USER … ACCOUNT LOCK`` (UC-2).
#:
#: **Not one of** :data:`ATTRIBUTE_KINDS`, and the absence is deliberate. Those
#: are the attributes a *policy* declares and `creds apply` enforces on its way
#: past; this is a verb an operator types, about a person who has left. So it
#: reports as an :class:`AccountChange` rather than an
#: :class:`AttributeChange` -- a value outside ``ATTRIBUTE_KINDS`` carried in a
#: field documented as one of them would be a contract saying two things.
#:
#: The run schema's ``action_kind`` enum lists it, because ``account suspend``
#: reports it.
ACCOUNT_LOCK = "account_lock"

#: Set an account's password: ``ALTER USER … IDENTIFIED BY`` (UC-2 §4.1).
#:
#: The same word UC-1's `creds apply` emits, so a personal reset and an
#: application rotation report a password change alike. :data:`ACCOUNT_UNLOCK`
#: above sets the rule: what a driver calls a step is what the document calls it,
#: not a second vocabulary translated at the output layer.
#:
#: `output/apply_view.py` and `output/finish_rollover_view.py` spell this and
#: :data:`ROLLOVER_FINISH` as literals. A driver uses these constants and never a
#: spelling of its own.
PASSWORD_SET = "password_set"

#: End an open password rollover window: ``ALTER USER … EXPIRE PASSWORD ROLLOVER
#: PERIOD`` (UC-1 §6.3, UC-2 §4.3).
ROLLOVER_FINISH = "rollover_finish"

#: Expire an account's password without setting one: the bare
#: ``ALTER USER … PASSWORD EXPIRE`` (UC-2 §2).
#:
#: Its own kind rather than :data:`PASSWORD_SET`, because no password is set.
#: The seen reset's ``IDENTIFIED BY … PASSWORD EXPIRE`` sets one and reports as
#: that. A reader who met ``password_set`` on a verb that draws nothing would be
#: told something false.
PASSWORD_EXPIRE = "password_expire"

#: What an account verb reports as, and the tuple exists for the reason
#: :data:`ATTRIBUTE_KINDS` does -- so a verb cannot report a kind without a
#: renderer noticing.
#:
#: A verb that issues several statements as one operation reports each as its
#: own row: the reset issues up to three (UC-2 §4.1), and `expire-password` two.
#: That is `apply_attributes`' rule read for a verb: a row per statement the
#: operation *considered*, so an account that was not locked says so rather than
#: being absent from the answer.
ACCOUNT_ACTIONS = (ACCOUNT_LOCK, ACCOUNT_UNLOCK, PASSWORD_SET, ROLLOVER_FINISH, PASSWORD_EXPIRE)

#: The kinds an :class:`AttributeChange` reports as, in the order
#: :meth:`Session.apply_attributes` enforces them.
#:
#: Kinds rather than attributes, and the two are not one-to-one: a kind may serve
#: several attributes, which is what :data:`ATTRIBUTE_SET` is for. What
#: distinguishes them on the row is the detail, which is why every implementation
#: writes one.
ATTRIBUTE_KINDS = (ACCOUNT_UNLOCK, ATTRIBUTE_SET)


# ------------------------------------------------------------------ errors ---


#: ``error.code`` for a tool account that holds the administrative power the
#: tool does not run with: a PostgreSQL superuser, or a MySQL account that can
#: use ``SYSTEM_USER``. The login succeeded, so the code is the tool's own.
ADMIN_REFUSED = "SOPULI-20007"


class DriverError(Exception):
    """A driver could not do what was asked.

    ``category``, ``exit_code`` and ``code`` are on the class for the reason
    :class:`~sopuli.store.protocol.StoreError` puts the first two there: the
    boundary reports what the error says about itself rather than inferring it
    from an exception type. ``category`` is one of the run document's, and
    ``database`` is the default because a statement the server refused is
    neither a configuration problem nor a usage one.

    ``code`` carries the **vendor** code where there is one -- ``ORA-01017`` --
    because CLAUDE.md's rule is that an ORA- code is never swallowed. A driver
    maps the code families that deserve their own category and hint; this class
    is where the answer lives.
    """

    category = "database"
    exit_code = ExitCode.FAILURE

    #: Whether the *password* was refused, and another should be drawn.
    #:
    #: On the class, and ``False``, for the same reason ``category`` and
    #: ``exit_code`` are: the boundary reports what an error says about itself
    #: rather than inferring it from an exception type. A driver that classifies
    #: its vendor codes sets it on the instance -- Oracle's does, from the
    #: ``regenerate`` that its own ``Diagnosis`` already computed -- and one that
    #: does not gets the safe answer without having to know the question.
    #:
    #: **``False`` is the answer that cannot loop**, which is why it is the
    #: default rather than something a driver must remember to deny. An unmapped
    #: code might be transient and might be a value the server will refuse
    #: forever; of the two ways to be wrong, drawing again is the one that burns
    #: rotations and locks accounts.
    #:
    #: Vendor-neutral on purpose. `sopuli.apply` is above the driver and must not
    #: import an Oracle module to find out that Oracle refused a password.
    regenerate = False

    #: Whether the statement carrying the password had been sent when this was
    #: raised.
    #:
    #: ``True`` once the statement was handed to the client library: the server
    #: refused it, so it crossed the network, or the connection failed during
    #: the call, where the driver cannot tell whether it did and says it did. A
    #: refusal the driver makes before building or sending it -- read-only, a
    #: missing account, a ``"`` in the password -- leaves it ``False``. The
    #: caller asks this to decide whether SOPULI-W031/W032 applies (#697),
    #: because only the driver knows which statement failed.
    password_sent = False

    #: A sentence `doctor` prints beside a failed connection, when the driver can
    #: tell why the server could not be reached and the reason is on this
    #: machine: an Oracle client too new for the server, for one. ``None`` on the
    #: class, and a driver sets it on the instance, so `doctor` asks the error and
    #: never a driver's list of codes.
    reach_warning: str | None = None

    #: Whether the refusal is about the one account asked for, not the target:
    #: a MySQL or MariaDB account on a plugin the tool does not set passwords
    #: for. A report that reads many accounts then gives that account the
    #: reason and keeps the target's other answers (`report history`, #1460).
    #: ``False`` on the class, so an error the driver did not mark stays the
    #: target's.
    about_account = False

    #: Whether the commit itself raised, in `sql run`'s write (UC-3). The
    #: statement ran and the commit was sent, so whether it took effect is
    #: unknown. ``False`` on the class; the Oracle runner sets it.
    commit_failed = False

    #: Whether a rollback in `sql run` could not undo every change: a table
    #: without transactions, such as MyISAM, keeps what the statement wrote
    #: (MySQL and MariaDB warning ``1196``, #1713 Q3). The rows may have
    #: changed although nothing was committed. ``False`` on the class.
    rollback_incomplete = False

    def __init__(
        self,
        message: str,
        *,
        hint: str | None = None,
        code: str | None = None,
        retryable: bool | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint
        self.code = code
        #: Whether the same call could plausibly succeed later: the run
        #: document's ``error.retryable``. A report, never acted on: nothing in
        #: sopuli retries on it. ``None`` unless a driver decided it from a code
        #: it has a row for, and the document then omits the field, because
        #: ``false`` would claim that a driver looked and decided.
        self.retryable = retryable

    def __str__(self) -> str:
        if self.hint:
            return f"{self.message}\n  hint: {self.hint}"
        return self.message


class UnsupportedCapabilityError(DriverError):
    """The target cannot do what the command needs (invariant 4, P1).

    Exit 5, and the message names **the capability and the target** -- never a
    generic error, and never discovered halfway through a run. The name is kept
    on the exception as well as in the message because the run document has a
    field for it: ``error.target_capability``, which is what a consumer branches
    on instead of parsing prose.
    """

    category = "capability"
    exit_code = ExitCode.UNSUPPORTED_CAPABILITY

    def __init__(
        self, capability: str, *, target: str, hint: str | None = None, remedy: str | None = None
    ) -> None:
        super().__init__(
            f'target "{target}" does not support {capability}',
            hint=hint,
        )
        self.capability = capability
        self.target = target
        #: How to give the target the capability, as one sentence, for a
        #: caller that words its own message around the refusal rather than
        #: repeating ``hint``: a report's warning (#1478). ``None`` where the
        #: driver has none to give.
        self.remedy = remedy


class InternalFaultError(DriverError):
    """A fault in sopuli, not in the config, the target or the store: category
    ``internal`` and exit 1 (#1640, #1644).

    A correct build never raises it. It is what a run reports when a check
    that should have come first did not, such as a closed session used again,
    or a step the run did not give what it needs. The hint says which. Raise
    it for that case only: an error the operator can fix has its own category.
    """

    category = "internal"
    exit_code = ExitCode.FAILURE

    @classmethod
    def unreachable_call(
        cls, target: str, *, product: str, what: str, hint: str
    ) -> InternalFaultError:
        """A session asked for something a capability check refuses first: a
        policy's `account:` attributes on a product that lacks them, or an
        expiry on PostgreSQL (#1640). ``product`` is how the message names
        what the target is, such as "a MySQL server", and ``hint`` says which
        check should have refused the call."""
        return cls(
            f'target "{target}" is {product}, and sopuli asked its driver to {what}: '
            "this is a fault in sopuli",
            hint=hint,
        )

    @classmethod
    def closed_session(cls, target: str) -> InternalFaultError:
        """A session used after it was closed (#1644). Every driver's change
        path reads on the session before it sends a password, so this is
        raised before anything crosses, and ``password_sent`` stays ``False``."""
        return cls(
            f'the session to target "{target}" is closed',
            hint="this is a fault in sopuli: a closed session was used again",
        )


class AuthenticationError(DriverError):
    """The database refused the credential the tool connected with.

    Exit 6, the same code the vault side uses for the same failure, because a
    scheduler branching on "something could not authenticate" should not have to
    know which half of the run it was.

    Not to be confused with a *verification* login failing: that is drift, exit
    3, and it is a :class:`VerifyResult` rather than an exception. One
    ``ORA-01017`` means two entirely different things depending on whose
    credential it was, which is why the driver classifies rather than guesses.
    """

    category = "authentication"
    exit_code = ExitCode.AUTH_FAILURE


# ------------------------------------------------------------------- types ---


@dataclass(frozen=True)
class Credential:
    """What a driver needs in order to connect, once P2's bootstrap has run.

    The bootstrap resolves one from ``external`` / ``vault`` / ``prompt`` /
    ``env``, in P2's order of preference. What arrives here is the outcome, and
    it is deliberately narrow: a username, a secret, or neither.

    ``external`` is the case with neither. A wallet or Kerberos supplies both
    identity and proof, the connection is made as ``/@alias``, and
    ``01-configuration.md`` §3a **refuses** a ``username:`` beside it rather
    than ignoring one -- a file that appears to name the connecting account
    while the wallet names another is worth stopping for, since "who" is half of
    every audit record.
    """

    username: str | None = None
    secret: Secret | None = None
    external: bool = False


@dataclass(frozen=True)
class PrivilegeAudit:
    """What a service account is granted, on both sides, and what was not checked.

    A driver's answer to "is this account fit to run the tool", and that is
    **two independent questions** rather than one: what it holds and should not
    (``over_granted``), and what it needs and may not have (``held``/``missing``).
    An account can be in both states at once, which is what a half-finished
    debugging session leaves behind, so neither answer implies anything about the
    other.

    A third thing is carried and is not a finding: **what was not looked at**.
    ``unaudited`` and ``unreadable`` are the difference between "I looked and
    found nothing" and "I could not look", and a report that merged them would
    have its most reassuring output be its least trustworthy. ``remedies`` is the
    part of that a site can do something about.

    Here rather than in a driver package for the reason :class:`Scope` is here:
    the output layer renders it, and one that imported a vendor module would make
    ``sopuli.output`` depend on which database a site happens to run. What is
    vendor-specific is *which* privileges these are and how they are discovered
    -- for Oracle, :mod:`sopuli.driver.oracle.privileges` -- and none of that
    appears in the shape.

    Sorted throughout, because this reaches a report a human compares between
    runs and dictionary order is nobody's contract.
    """

    #: §3 entries this account holds. What ``scope.over_granted`` carries.
    over_granted: tuple[str, ...] = ()
    #: §2 grants this account has. The positive side: a half-installed
    #: account is visible *here* rather than as six unrelated failures three
    #: commands later.
    held: tuple[str, ...] = ()
    #: §2 grants it does not have, spelled as the ``GRANT`` to issue. Empty is
    #: the answer a correct install gives, and the reason this section is emitted
    #: whether or not it is empty: a section that appeared only on a problem
    #: could not be quoted as evidence that there was none (E6).
    missing: tuple[str, ...] = ()
    #: Every role held, traversed. Reported whole rather than only where it
    #: matched, so a reader can see *how* an over-grant arrived -- a site role
    #: two levels up is a real case, and the one nobody guesses.
    roles: tuple[str, ...] = ()
    #: Direct system privileges granted commonly (``USER_SYS_PRIVS.COMMON``),
    #: which for a ``C##`` account is the difference between a grant that reaches
    #: every PDB and one that reaches this one.
    common: tuple[str, ...] = ()
    #: §3 entries that were not checked: the rows no view carries, plus whatever
    #: a refused or ungranted one took with it. Never empty on Oracle, where one
    #: row has no view to read at all.
    unaudited: tuple[str, ...] = ()
    #: Views that raised. Empty is the ordinary case; non-empty means the audit
    #: is partial and the report has to say so rather than read as clean.
    #:
    #: **A grant the product documents as optional does not belong here**: an
    #: estate that declined it is installed as documented, and a report that
    #: called every correct install partial would teach a reader to skip the
    #: line. Those rows go to ``unaudited`` and bring a ``remedies`` entry.
    unreadable: tuple[str, ...] = ()
    #: What a site could do to shrink ``unaudited`` or ``over_granted``, or about
    #: a declared account the audit found no role for, in the product's own words.
    #:
    #: Empty where nothing would help, which is the ordinary meaning of a row
    #: being unauditable. The strings are the driver's because a ``GRANT``
    #: statement is a fact about one product, and this class is deliberately free
    #: of any -- the same seam
    #: :data:`~sopuli.diagnostics.GUARDRAIL_REMEDIES` sits on. Rendered as a
    #: caveat rather than emitted in the run document, so no consumer parses it.
    #:
    #: **The one field here that is not sorted**, and the exception is the class
    #: docstring's own reason read the other way: sorting exists because
    #: dictionary order is nobody's contract, and every other field holds names
    #: that arrive from a query or a set. These are sentences, produced by a
    #: driver in a fixed sequence, and alphabetising prose orders it by whichever
    #: word happens to start it. :meth:`caveats` already orders by meaning rather
    #: than by spelling -- the partial-audit line first, because it changes how
    #: the rest is read -- and this follows that.
    remedies: tuple[str, ...] = ()
    #: How to grant what ``missing`` lists, in the product's own words: the
    #: pre-flight's hint. ``None`` where the driver has nothing to name.
    hint: str | None = None

    def caveats(self) -> tuple[str, ...]:
        """What a reader has to know before trusting ``over_granted``.

        Both lines, and the always-true one is deliberate. E6's argument for
        `doctor`'s install shape applies here word for word: a caveat that
        appears only when something is wrong cannot be quoted as evidence that
        nothing was. Somebody handing this run to an auditor needs "SYSDBA was
        not among the things checked" written down, not inferred from its
        absence.
        """
        lines = []
        if self.unreadable:
            lines.append("this audit is partial -- could not read " + ", ".join(self.unreadable))
        if self.unaudited:
            lines.append("not checked, and not visible from here: " + ", ".join(self.unaudited))
        # Last, and separate lines rather than a clause on the one above: the
        # caveat is what an auditor quotes and the remedy is what an operator
        # acts on, and only some of the rows above have one.
        lines.extend(self.remedies)
        return tuple(lines)

    @property
    def complete(self) -> bool:
        """Whether every row of §3's list actually got looked at.

        Never true on Oracle, and it is a property rather than a constant
        because that is a fact about §2's grant set rather than about this code,
        and the grant set can change. On Oracle one row is an object privilege
        with no view to read, which is a design question rather than a grant.
        """
        return not self.unaudited and not self.unreadable


@dataclass(frozen=True)
class Scope:
    """What the driver found when it connected -- observed, never configured.

    This is the run document's ``scope`` object minus ``labels``, which are the
    *config's* and are added by the view: a driver has no idea what a target set
    called this database, and inventing a field for it here would be a second
    place for labels to disagree with the estate.

    ``type`` and ``container`` are the two a target may *assert*
    (``01-configuration.md`` §3a). The driver reports what is true; comparing
    the two, and erroring with both values named, is
    :func:`sopuli.driver.oracle.capabilities.assert_scope`'s job. That check
    catches a ``dsn:`` edit which silently repointed a target at a
    different container.

    ``read_write`` is the one worth reading before the DDL. On a physical
    standby the answer is false, and P1 requires the refusal **up front** rather
    than a failure halfway through a statement.

    The document's ``offline_verify_available`` has no field here: it is
    ``supports(OFFLINE_VERIFY)``. One fact, reported twice in the schema because
    a consumer asks it directly, stored once here because two copies are two
    things that can disagree.
    """

    type: str = UNKNOWN
    container: str | None = None
    db_unique_name: str | None = None
    db_version: str | None = None
    #: The full release, including the release update. On Oracle 18c and later
    #: ``db_version`` is only the base release, ``23.0.0.0.0``, so this is the
    #: one to show a person. Every other driver gives ``db_version`` here.
    db_release: str | None = None
    open_mode: str | None = None
    read_write: bool | None = None
    capabilities: frozenset[str] = frozenset()
    #: How the tool is privileged here -- ``direct``, ``self`` or ``package``.
    #: Only ``direct`` is real (ADR-001); the others are the run schema's, kept
    #: so `doctor` has somewhere to put what it finds.
    privilege_model: str | None = None
    #: Privileges the service account holds and the tool does not need. A
    #: warning, never fatal: over-granting is what happens when somebody is
    #: debugging a permissions problem at 17:00 on a Friday, and the tool should
    #: notice rather than quietly benefit.
    over_granted: tuple[str, ...] = ()
    #: Whether this connection is encrypted. The tool sends a new password in
    #: ``ALTER USER`` over it, so an unencrypted connection carries the password
    #: in clear.
    encryption: Encryption = Encryption(
        hint="the driver did not report whether the connection is encrypted"
    )

    def supports(self, capability: str) -> bool:
        """Whether this connection reported ``capability``."""
        return capability in self.capabilities

    @property
    def release(self) -> str | None:
        """The release to show a person: ``db_release``, else ``db_version``.

        Where ``VERSION_FULL`` reads empty and ``VERSION`` does not, the base
        release still says more than "release unknown".
        """
        return self.db_release or self.db_version


@dataclass(frozen=True)
class UserState:
    """One account as the database describes it (UC-1 §3's ``DbState``).

    Three separate things read this: UC-1 §5's pre-flight, the client-side
    guardrails, and `creds status`. It is product-neutral on purpose --
    P1 says Oracle's shape must not leak into the interface -- so the fields are
    named for what they *mean* and the Oracle driver maps its dictionary onto
    them:

    ================================  ==========================================
    field                             Oracle
    ================================  ==========================================
    ``status``                        ``DBA_USERS.ACCOUNT_STATUS``
    ``password_expires_at``           ``DBA_USERS.EXPIRY_DATE``
    ``vendor_maintained``             ``DBA_USERS.ORACLE_MAINTAINED``
    ``password_file_member``          ``V$PWFILE_USERS``
    ``failed_logins``                 ``SYS.USER$.LCOUNT``
    ``failed_login_limit``            the profile's ``FAILED_LOGIN_ATTEMPTS``
    ``password_changed_at``           ``DBA_USERS.PASSWORD_CHANGE_DATE``, or
                                      ``SYS.USER$.PTIME`` where that column
                                      does not exist
    ================================  ==========================================

    **``name`` is the spelling the database gave back**, and it is the only
    spelling that may reach a statement (``02-oracle-privileges.md`` §4). Never
    the raw string from the config file.

    Three fields are ``None``-when-unknown rather than defaulted, and the
    distinction is load-bearing in each case:

    * ``password_changed_at`` -- its source depends on the release (decision #386).
      Where ``DBA_USERS`` has no ``PASSWORD_CHANGE_DATE`` column the value is
      ``SYS.USER$.PTIME``, behind the optional grant, and ``None`` without it. Which
      releases have the column is in ``docs/measurements.md``; 12.1 is unmeasured
      (unverified: pw-changed-source). Nothing gates on it (Q9: `--max-age-days`
      reads the vault's ``rotated_at`` and only that), so reporting nothing costs
      nothing and guessing would be all cost. Saying *why* there is nothing is
      :attr:`password_changed_unknown`.
    * ``failed_logins`` -- ``None`` where ``READ ON SYS.USER$`` was not
      granted, which is the default (decision P2). The ``LCOUNT`` guard is then
      unavailable and `check` must say so plainly rather than run a weaker
      version of it silently.
    * ``vendor_maintained`` -- ``None`` on 11.2, where the column does not
      exist. That is precisely the case the guardrails' literal deny list covers
      (``02-oracle-privileges.md`` §4 check 5), so it must not read as "no".
    """

    name: str
    status: str
    locked: bool = False
    #: A person locked the account, as `account suspend` does, so a reset
    #: refuses it (H4). A lock a failed-login limit set is not one. Oracle's
    #: status tells the two apart, and :func:`sopuli.reset.decide` parses it;
    #: a driver whose lock has no timed form sets this instead, as PostgreSQL
    #: does for ``NOLOGIN`` (#1201).
    deliberately_locked: bool = False
    #: Why a lock the status shows as deliberate looks set by failed logins, in
    #: the driver's words, and ``None`` otherwise. Oracle shows a lockout under a
    #: ``PASSWORD_LOCK_TIME`` of ``UNLIMITED`` as ``LOCKED``, the same as a lock
    #: a person set. A reset still refuses it (H4). This sentence only lets the
    #: refusal say what the failed-login count shows (#1454).
    lockout_evidence: str | None = None
    #: The password has **stopped working**. Deliberately not true of an account
    #: in its grace period, which is :attr:`in_grace` -- Oracle spells that
    #: ``EXPIRED(GRACE)``, and the token ``EXPIRED`` is inside it. Reading the two
    #: as one would make `check` report a working account as expired and skip the
    #: login that would prove it.
    expired: bool = False
    #: The account must set its own password at its next login before the
    #: tool can set one: SQL Server's pending ``MUST_CHANGE``, which refuses
    #: ``CHECK_POLICY = OFF`` (``15128``) and so any password value. Also
    #: :attr:`expired`. `creds generate` stages nothing for it and `creds
    #: apply` says so in :data:`MUST_CHANGE_PENDING`'s words (#1594).
    pending_must_change: bool = False
    #: The password still works and is on notice: past its ``PASSWORD_LIFE_TIME``
    #: and inside the window ``PASSWORD_GRACE_TIME`` grants. Mutually exclusive
    #: with :attr:`expired` -- one is a credential that has stopped working and
    #: the other is one that has not.
    in_grace: bool = False
    profile: str | None = None
    #: The profile's **effective** password limits, each as the database spells
    #: the value -- a number, ``UNLIMITED``, or a vendor word. Never ``DEFAULT``:
    #: Oracle reports that string for a resource the profile does not set, and
    #: resolving it against the ``DEFAULT`` profile happens in the driver so a
    #: caller cannot mistake the word for a threshold.
    #:
    #: Separate fields rather than one bag, on ``01-configuration.md`` §10's
    #: argument: a mapping keyed by vendor resource names would accept a
    #: misspelled key and answer ``None`` to the caller that needed it.
    failed_login_limit: str | None = None
    #: ``PASSWORD_ROLLOVER_TIME``, which :meth:`Session.require_rollover` reads
    #: at plan time to decide whether a rollover strategy can run here at all.
    rollover_time: str | None = None
    password_reuse_max: str | None = None
    password_reuse_time: str | None = None
    password_versions: tuple[str, ...] = ()
    password_changed_at: datetime | None = None
    #: Why :attr:`password_changed_at` is ``None``, in the driver's words, and
    #: ``None`` whenever it is not. A sentence rather than an enum because the
    #: useful part is product-specific -- *which* view is missing and *which*
    #: grant supplies the value -- and this object is not allowed to know that.
    #:
    #: Without it the absence would look the same whatever caused it: ``-`` in
    #: `creds status`, and no ``password_age_days`` in the run document, whether
    #: the release has no such column or something could not be read. Only one
    #: of those is worth investigating.
    password_changed_unknown: str | None = None
    #: When the password stops working, from ``DBA_USERS.EXPIRY_DATE``. During a
    #: grace period this is the **end of the grace window**, which is what makes
    #: it the deadline worth reporting: in "in sync, and expiring on Friday",
    #: *when* is most of the sentence.
    #:
    #: ``None`` where the profile expires nothing, which is the ordinary state of
    #: an account on a profile with ``PASSWORD_LIFE_TIME UNLIMITED``. Never
    #: substituted for: no date and a date in the far future are different
    #: answers, and only one of them is true.
    password_expires_at: datetime | None = None
    failed_logins: int | None = None
    rollover_active: bool | None = None
    rollover_ends_at: datetime | None = None
    #: Whether the account's **profile** grants a rollover window at all, which
    #: is a different question from :attr:`rollover_active` -- that is whether one
    #: is open *now*. Read by :mod:`sopuli.strategy` to decide which regime
    #: a change will run under, and computed here rather than there because
    #: ``rollover_time`` is a string in whatever the database spells and parsing
    #: it is vendor work. ``None`` where nothing was read -- which
    #: :func:`sopuli.strategy.opens_window` takes as *no*, the direction that
    #: cannot surprise anybody.
    rollover_enabled: bool | None = None
    #: The rollover window the profile grants, in days, or ``None`` where it
    #: could not be read. ``0.0`` is a window turned off. Converted by the driver
    #: from :attr:`rollover_time`, which is a string in the product's own units,
    #: so `creds status` can show it without parsing a vendor's spelling.
    rollover_days: float | None = None
    vendor_maintained: bool | None = None
    #: Whether the name is one the product supplies, by the driver's own list.
    #: Guardrail 5 reads it only where :attr:`vendor_maintained` is ``None``: a
    #: database that can describe its own accounts outranks a list.
    supplied_name: bool = False
    password_file_member: bool | None = None
    #: Roles held, upper-cased.
    roles: frozenset[str] = frozenset()
    #: What the driver counts as administrative, which guardrail 4 refuses: roles
    #: from :attr:`roles`, and on a product with role attributes, those
    #: attributes too. On Oracle, ``DBA``, ``PDB_DBA``, ``CDB_DBA`` and
    #: ``AUDIT_ADMIN``. On PostgreSQL, ``REPLICATION``, ``BYPASSRLS`` and
    #: ``CREATEROLE``, and membership in a built-in role that reaches past the
    #: database, such as ``PG_READ_ALL_DATA``.
    admin_roles: frozenset[str] = frozenset()
    #: The account passes every privilege check the server makes: a PostgreSQL
    #: superuser. Guardrail 6 refuses it, and no flag waives that. The Oracle
    #: driver never sets it: the nearest thing there, ``SYSDBA``, is a
    #: password-file privilege, which :attr:`password_file_member` reports.
    superuser: bool = False
    #: The server setting that reserves this account, so that only a superuser
    #: may change it, or ``None`` where nothing does. On PostgreSQL with
    #: supautils, as on Supabase, it is ``supautils.reserved_roles``. Guardrail 8
    #: refuses the account, and no flag waives that (#1111).
    reserved_by: str | None = None
    #: The privileges the account holds or can activate beyond its own data,
    #: each spelled ``"<PRIVILEGE> ON <object>"``, sometimes with
    #: ``" through <role>"`` appended. The MySQL driver fills it; the Oracle and
    #: PostgreSQL drivers leave it empty, because their administrative power is
    #: in :attr:`admin_roles` and :attr:`superuser`. Guardrail 9 refuses an
    #: account with any, and no flag waives that (#1222).
    #:
    #: **Empty means read and found none**, never "could not read": a driver
    #: that cannot read an account's grants raises, so check 9 never passes on
    #: a read that did not happen.
    global_privileges: frozenset[str] = frozenset()
    #: Why the driver could not read every path from this account to a
    #: privilege that :attr:`global_privileges` would report, or ``None``
    #: where it read them all. Guardrail 9 refuses the account with this
    #: reason, as it refuses one that holds a global privilege. The SQL Server
    #: driver sets it where the tool login lacks ``VIEW ANY DEFINITION``
    #: (#1567); the other drivers raise instead of reading less.
    admin_unread: str | None = None
    #: The account this session is connected as: the tool's own. Guardrail 7
    #: refuses it unless ``--force`` waives it (#1059). A plain ``bool``, unlike
    #: the three-valued fields above, because every driver can answer it: the
    #: session always knows who it is.
    session_account: bool = False


@dataclass(frozen=True)
class ChangeResult:
    """What one mutating call did.

    ``changed`` is the run document's ``results[].changed``, and it is
    deliberately not the same question as ``state``: one is *whether this run did
    anything*, the other is *what is true now*. An idempotent re-run reports
    ``changed: false`` and a perfectly healthy state, and collapsing the two
    would break one of the two consumers (``03-json-output.md`` §2).
    """

    changed: bool
    detail: str | None = None
    #: Whether the old password still works beside the new one because this
    #: call retained it (:data:`OLD_RETAIN`, MySQL). ``False`` where a profile
    #: opens a window: the account's state says so there.
    retained: bool = False
    #: Whether this call ended any password the account kept beside the new
    #: one (:data:`OLD_DISCARD`, MySQL), so none is open now (#1254). ``False``
    #: where the driver sent nothing for it.
    discarded: bool = False
    #: What the old password this call kept will not do, for the row to say:
    #: :meth:`Session.require_rollover`'s caveat. ``None`` everywhere else.
    caveat: str | None = None


@dataclass(frozen=True)
class VerifyResult:
    """The answer to "does this password work here", and how hard it was asked.

    Mirrors the run document's ``verification``. ``result`` is never an
    exception: a wrong password is drift (exit 3), which is what makes `check`
    schedulable, and an exception here would make a scheduled check
    indistinguishable from a broken one.

    ``lockout_margin_hit`` is the field that says the tool **declined to try**.
    UC-1 §7's whole point is that a naive check locks production accounts, so
    "we did not attempt this" has to be reportable as its own outcome rather
    than folded into a failure.

    ``failed_logins`` and ``failed_login_limit`` are ``None`` where the guard
    could not read them for this account: the ``SYS.USER$`` grant is absent,
    or the account is a common account outside ``CDB$ROOT``, whose count and
    limit are the root's (#1122). ``detail`` then says which.
    """

    method: str
    result: str
    latency_ms: int | None = None
    failed_logins: int | None = None
    failed_login_limit: str | None = None
    lockout_margin_hit: bool = False
    detail: str | None = None
    #: What the server said on a login that **succeeded**, in its own words and
    #: carrying its vendor code.
    #:
    #: Separate from :attr:`detail` rather than folded into it, and the separation
    #: is the point: ``detail`` explains the ``result`` -- why this is a pass, a
    #: fail or an unavailable -- while this is a diagnostic that came *with* a
    #: pass and explains nothing about it. A consumer alerting on "the server had
    #: something to say" would otherwise have to parse the sentence that says why
    #: verification succeeded.
    #:
    #: ``None`` on every ordinary login, which is almost all of them.
    warning: str | None = None
    #: ``False`` only where a driver that has ``verify_reaching`` settled the
    #: answer without logging in, because another account could have answered
    #: the login: MariaDB's check rule (#1270, decision 3). `creds apply` may
    #: then make the one reaching login of #1316 instead, and never after a
    #: login that was made. It is not "no login happened" in general: other
    #: results that make no login, such as a missing account or MySQL's
    #: unreachable account, keep ``True``, because no reaching login could help
    #: them. Not part of the run document: ``detail`` says it for a reader.
    attempted: bool = True
    #: ``True`` where the server refused the password at login, whatever
    #: ``result`` says. On MySQL a refusal over a session that need not be TLS
    #: is ``unavailable`` (#1410), because an account that requires TLS refuses
    #: its right password there too; `creds finish-rollover`, which goes ahead
    #: on an unavailable login, still stops on a refusal. Not part of the run
    #: document: ``detail`` says it for a reader.
    refused: bool = False


@dataclass(frozen=True)
class AccountAttributes:
    """The non-password attributes a run may enforce on an account (UC-1 §5).

    P1's ``opts``, typed. **One field per attribute and never a mapping**, which
    is ``01-configuration.md`` §10's rule and the reason this type exists at all:
    a bag would accept a misspelled key, do nothing, and report that it had done
    nothing wrong. **UC-1 §5's list is closed**, and its other names belong to
    other use cases (decisions #302 and #303), so a new field here is a decision
    rather than an implementation detail.

    **Every attribute is opt-in and defaults to off.** UC-1 §5's rule, and the
    reason it is not merely a default: a tool that unlocked an account because it
    found one locked, or moved it to a profile because a policy named one, would
    be making a change nobody asked for during a credential rotation -- which is
    the worst moment in the estate for a surprise.
    """

    #: Unlock a locked account before the password is set. Declared by
    #: ``policies.<name>.account.unlock_if_locked``.
    unlock: bool = False
    #: The profile the account is to sit on, or ``None`` where none was declared.
    #: ``policies.<name>.account.profile``.
    #:
    #: **A name out of a file, so it is not the spelling that reaches a
    #: statement.** Which profiles exist is a property of each target, and
    #: ``02-oracle-privileges.md`` §4's rule about account names applies here
    #: unchanged: the driver resolves it against the dictionary and uses what came
    #: back. :meth:`Session.resolve_profile` is that resolution, exposed because
    #: the pre-flight wants the same answer before anything is written.
    profile: str | None = None

    def requested(self) -> bool:
        """Whether anything at all was declared.

        The caller's reason to skip :meth:`Session.apply_attributes` entirely:
        an estate that declares no attributes pays no round trip for the ones it
        did not ask for.
        """
        return self.unlock or self.profile is not None


@dataclass(frozen=True)
class AttributeChange:
    """What enforcing **one** attribute did.

    A :class:`ChangeResult` with the attribute's name on it, rather than the one
    result P1's sketch returned for the whole call. UC-1 §5 asks for each
    attribute to be *reported as a separate change so the diff stays readable*,
    and a single result for several attributes could not say which of them moved.

    ``changed`` is the same question it is everywhere else -- *did this run do
    it* -- so an account that was already unlocked comes back ``False`` with a
    detail saying so, and invariant 9 is satisfied by the driver rather than by a
    caller remembering to ask first.
    """

    #: One of :data:`ATTRIBUTE_KINDS`, which is the document's ``action_kind``
    #: word. Where a kind serves more than one attribute -- :data:`ATTRIBUTE_SET`
    #: does -- the detail is what says which.
    attribute: str
    changed: bool
    detail: str | None = None


@dataclass(frozen=True)
class AccountChange:
    """What one **account verb** did to one account (UC-2).

    Distinct from :class:`AttributeChange`, which reports enforcing an attribute
    a *policy* declared on `creds apply`'s way past. An account verb is something
    an operator typed, so the two are different events even where the DDL is
    similar, and one type carrying both would have an ``attribute`` field naming
    something no policy can declare.

    ``status`` is ``ACCOUNT_STATUS`` **as it was read**, before anything was
    issued. It is on the result rather than left to the caller for the reason
    UC-2 §5 gives: every one of these verbs reports the state it found, and a
    caller that had to read it again could report a state a different run had
    since changed.
    """

    #: One of :data:`ACCOUNT_ACTIONS`.
    action: str
    changed: bool
    status: str
    detail: str | None = None


class PartialAccountChangeError(DriverError):
    """A multi-statement account verb failed **after** changing something.

    Raised where an earlier statement committed and a later one did not. DDL
    commits as it goes, so there is no rolling the first back. Without this the
    caller could only see an exception, and would report the account untouched
    when it was not.

    ``completed`` is the :class:`AccountChange` rows for the statements that
    ran, in order. ``cause`` is the failure itself, whose category, exit code,
    vendor code, hint and ``retryable`` this error carries unchanged, so a caller
    that reports it as an ordinary failure still reports the server's own words.

    ``hint`` goes before the cause's own hint. It is what the driver knows and
    the server does not: what the committed statements left behind, and how to
    finish by hand.
    """

    def __init__(
        self,
        cause: DriverError,
        *,
        completed: tuple[AccountChange, ...],
        hint: str | None = None,
    ) -> None:
        hints = [one for one in (hint, cause.hint) if one]
        super().__init__(
            cause.message,
            hint="; ".join(hints) or None,
            code=cause.code,
            retryable=cause.retryable,
        )
        self.category = cause.category
        self.exit_code = cause.exit_code
        # Sent if the failing statement carried it, or if one that completed
        # did: a window that failed to close comes after the password went out.
        self.password_sent = cause.password_sent or any(
            one.action == PASSWORD_SET for one in completed
        )
        self.cause = cause
        self.completed = completed


# --------------------------------------------------------------- interface ---


@runtime_checkable
class Session(Protocol):
    """A live connection to one target, and everything done through it.

    Every method here is scoped to the target this session reached. That is the
    reason the operations live on the session rather than on the driver: the
    same driver reaches twenty-one PDBs with twenty-one different capability
    sets, and invariant 3 caches the answer per session.
    """

    def scope(self) -> Scope:
        """What this connection is, and what it can do.

        Probed on first use and **cached for the life of the session**
        (invariant 3). Never derived from a version number in the config file --
        that is the rule this method exists to make unavoidable.
        """
        ...

    def describe_user(self, account: str) -> UserState | None:
        """The account's state, or ``None`` if there is no such account.

        ``None`` is UC-1's ``ACCOUNT_MISSING``, and it is not an error: the tool
        does not create accounts (Q8 -- provisioning belongs to its own use
        case), so a missing one is a state to report, not a failure to recover
        from.
        """
        ...

    def byte_limit(self) -> ByteLimit:
        """How long a password may be on this target, in the encoding the server
        stores it in.

        A command asks before it draws a password, so the draw fits the target
        it is for. Cached per session.
        """
        ...

    def privileges(self, *, accounts: tuple[str, ...] = ()) -> PrivilegeAudit:
        """What the tool's own account holds beyond what it needs.

        ``doctor --check-privileges`` and the creds pre-flight ask. Over-granting
        is never a refusal; it warns (P5).

        ``accounts`` is the accounts on this target the caller asks about:
        `doctor` passes every one the config declares, and the pre-flight the
        ones it surveys. A driver whose grants are per account audits each one. One whose grant
        reaches every account, as Oracle's ``ALTER USER`` does, ignores it.
        """
        ...

    def set_password(
        self,
        account: str,
        secret: Secret,
        *,
        old_password: str = OLD_DISCARD,
        previous: Secret | None = None,
    ) -> ChangeResult:
        """Set ``account``'s password to ``secret``.

        ``old_password`` is one of :data:`OLD_PASSWORD_MODES`, and only a driver
        that keeps a second password on request acts on it.

        ``previous`` is the vault's ``current`` as the run read it, the password
        the account is expected to have. The command passes it when
        ``old_password`` asks to keep one, and it is ``None`` otherwise, or
        where the vault holds no ``current``. A server that keeps the old
        password itself (Oracle, MySQL) ignores it, and keeps whatever the
        account really had. MariaDB keeps an old password only by being sent
        its value again, beside the new one (#1271): it keeps the vault's
        value, and refuses before sending anything where it is asked to keep
        one and ``previous`` is ``None``.

        With :meth:`finish_rollover`, the calls in this interface that reveal
        a secret to send it, which is invariant 2's driver call.

        Implementations are bound by invariants 11, 13 and 14: a password
        containing ``"`` is refused rather than escaped, the statement is never
        wrapped in a PL/SQL block, and the password is never bound. The
        driver's statement builder applies them; this is the call that issues
        what it built.
        """
        ...

    def suspend_account(self, account: str) -> AccountChange:
        """Lock ``account`` deliberately -- the offboarding state (UC-2).

        **Idempotent, and the driver is what makes it so** (invariant 9), as
        :meth:`apply_attributes` is: the implementation reads the state first and
        issues nothing where the account is already locked. Oracle accepts
        ``ACCOUNT LOCK`` against a locked account silently, so an implementation
        that issued unconditionally would report a change every time.

        **A `LOCKED(TIMED)` account is not already suspended**, and an
        implementation must not treat it as one. The timed lock is what a
        failed-login limit produced and `PASSWORD_LOCK_TIME` clears on its own;
        this is somebody's decision, and it does not expire. Reporting
        ``changed: False`` there would say an offboarding had already happened
        when what is true is that a person mistyped their password.

        Returns an :class:`AccountChange` whether or not anything was issued,
        carrying the status it read and a detail naming it.

        **Refused on a read-only target before anything is issued**, like every
        other mutating call here: a physical standby would otherwise take the
        statement as far as the cursor and fail there.
        """
        ...

    def reset_password(
        self, account: str, secret: Secret, *, expire: bool, keep_rollover: bool = False
    ) -> tuple[AccountChange, ...]:
        """Hand ``account`` a new password -- UC-2 §4.1's whole operation.

        Distinct from :meth:`set_password`, which is UC-1's one statement against
        an application account. A personal reset is **up to three** statements
        issued as one operation, each conditional on the state the driver reads
        first, and they belong together rather than in a caller that would have
        to re-derive the conditions and get the order right:

        1. ``ACCOUNT UNLOCK``, only where the account is locked by a failed-login
           limit;
        2. the password itself, with ``PASSWORD EXPIRE`` where ``expire``;
        3. ``EXPIRE PASSWORD ROLLOVER PERIOD``, unless ``keep_rollover``.

        Returns one :class:`AccountChange` per statement the operation
        *considered*, in that order, whether or not it was issued --
        :meth:`apply_attributes`' rule, and for its reason: an account that was
        not locked is a row saying so, not an absent row a caller has to read as
        an answer.

        **A deliberately locked account is refused, and a timed lock is not**
        (H4). The first is an offboarding somebody performed, and handing
        that person a working password would undo it silently; the second is what
        a mistyped password produces, and clearing it is the reset's job.
        :meth:`suspend_account` is the verb that sets the first, so the two calls
        agree on what the state means.

        **``expire`` is the seen path and never a default.** UC-2 §1: the seen
        path always expires, because expiry is what ends the DBA's exposure, and
        the unseen path never does, because nobody but the owner is meant to know
        the value. There is no third reading, so the argument is required rather
        than defaulted -- a caller that has not decided which path it is on has
        not decided what it is doing.

        **The window is closed by default** (§4.3), which is the one place UC-2
        defaults the opposite way to UC-1: there the old password's holders are
        applications nobody can enumerate, and here the only holder is the person
        being reset, whose not having it is the premise. ``keep_rollover`` is for
        the reset where they *do* still know it.

        **On the seen path the close is what makes the expiry end the
        exposure** (#541). ``IDENTIFIED BY … PASSWORD EXPIRE`` on an account
        whose password still authenticates opens a window on a rollover profile,
        and the old password stays live in it (07's Q7). The close ends it:
        measured from ``OPEN`` and from ``EXPIRED(GRACE)``, on 26ai 23.26.3.0.0
        and 21c 21.3.0.0.0, the old password then answers ``ORA-01017`` and only
        the new, expired one authenticates (probe 09's R9 and R12). So
        ``expire`` with ``keep_rollover`` is refused before anything is issued:
        it would leave two live passwords, one of them seen by the DBA.

        **A failure after a statement committed raises
        :class:`PartialAccountChangeError`**, carrying the rows that ran.
        Two cases, and the caller treats them differently: an unlock followed by
        a failed set leaves the password unchanged and the account open, and a
        set followed by a failed close leaves the new password live and the old
        one possibly working until the window ends. The second carries a hint
        that says to assume it works, and how to close the window by hand. A
        failure with nothing committed before it is raised as it came.
        """
        ...

    def expire_password(self, account: str) -> tuple[AccountChange, ...]:
        """Force ``account`` to change its password at next logon (UC-2 §2).

        Two statements, each conditional on the one state the driver reads first,
        and returned as one :class:`AccountChange` per statement *considered*, in
        this order -- :meth:`reset_password`'s rule:

        1. **end an open rollover window** (:data:`ROLLOVER_FINISH`), only where
           one is open;
        2. **expire the password** (:data:`PASSWORD_EXPIRE`), only where it is
           not already expired.

        **The window is closed because expiring does not close it** (decision #525).
        Measured on 26ai Free 23.26.2.0.0: expiring an account with an open window
        leaves ``EXPIRED & IN ROLLOVER``, and the *old* password still answers
        ``ORA-28001`` -- it authenticates, and it is itself a way to set the next one.
        Closing first kills it (``ORA-01017``). It is the reset's default (H4) for the
        reason given there: the only holder of the old password is the person whose
        account this is.

        **Close first, then expire, and the order is about failure.** Both orders
        reach plain ``EXPIRED`` (measured). If the second statement fails, close
        then expire leaves ``OPEN`` with the old password already dead, while
        expire then close would leave the old password alive by accident.

        **Only an open window is closed, not a profile that grants one.** The
        bare expiry sets no password and so opens no window -- measured: on a
        rollover profile with none open it leaves plain ``EXPIRED``. That is where
        this differs from the reset, whose own ``IDENTIFIED BY`` opens one.

        **Idempotent** (invariant 9). The converged state is expired with no
        window open. Oracle accepts a second ``PASSWORD EXPIRE`` silently
        (measured), so the driver issues nothing where the account is already
        there. ``EXPIRED(GRACE)`` is **not** already expired: the password still
        logs in, and expiring it is a real change (measured).

        **A lock is left alone, either kind.** Expiry and a lock are independent
        components of the status (measured: ``LOCKED`` becomes
        ``EXPIRED & LOCKED``), and this verb unlocks nothing -- the reset is
        what does that.

        **Refused on a read-only target before anything is issued**, like every
        other mutating call here.

        **A failure after the window closed raises
        :class:`PartialAccountChangeError`**, carrying the close. By then the old
        password is already dead and cannot be revived, and a caller that saw only
        an exception would report the account as untouched.
        """
        ...

    def audit_coverage(self, account: str) -> AuditCoverage:
        """Whether the database audits the DBA's routes to acting as ``account``.

        The unseen reset records the answer (UC-2 §1, H10). It never warns and
        never refuses on it, so this **never raises**: a read that fails is an
        answer of ``audited=None`` with the reason, as a connection's encryption
        is. A run must not stop over a fact it only records.

        ``account`` is the name as the database stores it, from
        :meth:`describe_user`.
        """
        ...

    def apply_attributes(
        self, account: str, attributes: AccountAttributes
    ) -> tuple[AttributeChange, ...]:
        """Enforce the non-password attributes ``attributes`` declares (UC-1 §5).

        **One entry per attribute that was declared**, in
        :class:`AccountAttributes` field order, whether or not it turned out to need
        doing -- an account that is already unlocked is ``changed: False`` and a row
        saying so, not an absent row. §5 wants each attribute reported as its own
        change, and a consumer that had to infer "not declared" from "not present"
        would be reading the policy out of the results.

        **Nothing is inferred.** An attribute the caller did not set is not
        enforced, so a run against an estate declaring none of them returns an
        empty tuple and issues nothing.

        **Idempotent, and the driver is what makes it so** (invariant 9): the
        implementation reads the account's state and issues nothing where the
        attribute already holds. That is the opposite of :meth:`set_password`,
        which cannot ask a database whether a password is already a given value
        -- here the state is readable, so a second run reports ``changed: False``
        without the command having to remember to check.

        Raises :class:`UnsupportedCapabilityError` where the target cannot do
        what was asked, naming the capability (invariant 4).
        """
        ...

    def resolve_profile(self, profile: str) -> str | None:
        """The profile as this database spells it, or ``None`` if it has none.

        ``None`` is the same kind of answer :meth:`describe_user` gives for a
        missing account: a fact about this target, not a failure. Which profiles
        exist varies from database to database, and an estate that names one that
        exists on nineteen PDBs and not the twentieth is the ordinary case rather
        than a broken config -- so the caller decides what it means. UC-1 §8's
        pre-flight makes it a finding and refuses before anything is written;
        :meth:`apply_attributes` makes it an error for that one account.

        The **spelling** is the return value rather than a boolean for
        ``02-oracle-privileges.md`` §4's reason about account names: a quoted
        identifier is case-sensitive, so the only spelling that may reach a
        statement is the one the dictionary gave back. A caller that only wanted
        to know whether it exists gets that from ``is not None``.
        """
        ...

    def resolve_role(self, role: str) -> str | None:
        """The role as this database spells it, or ``None`` if it has none.

        :meth:`resolve_profile`'s argument for the other predicate kind, and it
        exists because UC-2 §2 draws a distinction that an account list cannot:
        a `role:` predicate naming a role that **does not exist** is a
        misspelling and is refused, while one that exists and matches **no
        accounts** is a true answer about today's estate. Both are an empty
        result from :meth:`accounts_matching`, so something has to ask separately.
        """
        ...

    def accounts_matching(
        self, *, profile: str | None = None, role: str | None = None
    ) -> tuple[str, ...]:
        """Every account a predicate admits, as the dictionary spells them.

        The resolution half of H1's predicate. :func:`sopuli.personal.admits`
        answers "does this rule admit that account" for a verb acting on one
        name; this answers "which accounts does this rule admit", for the verb
        that lists them.

        **An implementation must resolve a role transitively**, including
        accounts that hold it through another role. `admits` decides membership
        against the traversed set, so an enumeration reading only direct grants
        would show an operator *fewer* accounts than a reset would accept — and a
        listing that under-reports what a predicate admits is worse than none,
        because it will be read as the whole set.

        **Empty is an answer, not an error** (UC-2 §2). Whether the profile or
        role exists is :meth:`resolve_profile`/:meth:`resolve_role`'s question,
        asked first by the caller that needs to tell a misspelling from an empty
        estate.

        Exactly one of ``profile`` and ``role`` is given; neither and both are
        programming errors.

        **This returns names, and it does not widen anything.** Invariant 5's
        second sentence is untouched: a mutating verb still requires the account
        named on the command line and refuses any name the predicate does not
        admit. What this feeds is a listing.
        """
        ...

    def verify_password(
        self,
        account: str,
        secret: Secret,
        *,
        method: str = VERIFY_LOGIN,
        lockout_margin: int = 2,
        attempts: int = 1,
        for_check: bool = False,
    ) -> VerifyResult:
        """Whether ``secret`` authenticates as ``account``.

        ``for_check`` says the login is `creds check`'s. MySQL's lockout guard
        runs on that login only (#1515): the login after a change, or before a
        rollover is closed, uses the password the run just set or keeps, and
        stays unguarded there, as before. Every other driver ignores it.

        ``lockout_margin`` is UC-1 §7 mitigation 2's headroom -- how many failed
        logins the driver must leave unspent -- and it is **on the interface
        rather than only on the driver** because `check --lockout-margin` is a
        flag: a command calls this protocol, so a margin that lived on the Oracle
        implementation alone would be configurable in the CLI and silently 2 by
        the time it reached a database.

        ``attempts`` is how many logins the run intends against this account, so
        that a second value checked (`--include-previous`) is budgeted before it
        is spent rather than doubling the spend on the counter the margin
        protects.

        ``method`` is one of :data:`VERIFY_METHODS`; ``login`` is the default
        unconditionally (Q1). ``hash`` compares a stored verifier and makes
        no attempt, so ``lockout_margin`` and ``attempts`` do not apply to it, and
        a driver refuses it -- naming the target -- where it has nothing to
        compare rather than comparing something weaker. A driver
        that cannot honour a method raises
        :class:`UnsupportedCapabilityError` rather than quietly doing a
        different one -- the distinction between "verified by hash" and
        "verified by logging in" is the difference between no lockout risk and
        some.

        **One attempt, and no retry** (UC-1 §7 mitigation 1). This signature
        takes one secret and returns one result for that reason: there is no
        shape here for a back-off loop to hide in.
        """
        ...

    def require_verifier(self, account: str, secret: Secret) -> None:
        """Refuse ``check --method hash`` or ``both`` for ``account``, or say nothing.

        Asked at plan time, before any account is checked, so an explicit method
        a target cannot honour fails as :class:`UnsupportedCapabilityError`,
        exit 5, naming the target (invariant 4) rather than as a row partway
        through a run. ``secret`` is the value about to be compared, because one
        refusal is about it rather than about the account: a database character
        set that cannot hold it means the server hashed a converted copy.

        A missing account says nothing; the run reports it per account.
        """
        ...

    def require_rollover(self, account: str) -> str | None:
        """Refuse ``--strategy rollover`` for ``account`` here, or allow it.

        Allowed, it returns ``None``, or a caveat: one sentence about what the
        window will not do for this account, which the run reports as
        `SOPULI-W064`. MariaDB returns one for an ``ed25519`` account, where a
        PyMySQL client can use only the new password (#1271).

        Two conditions, failing differently, which is why this is one call rather
        than a capability check somebody has to remember to pair with a profile
        read:

        * **the release has no such feature** --
          :class:`UnsupportedCapabilityError`, exit 5, naming the capability and
          the target (invariant 4). **Asked first, before the account is read**:
          the pre-flight relies on it to refuse a target with no rollover
          whether or not a declared account exists (#1072);
        * **the account's profile grants no window** -- a
          :class:`DriverError` whose hint carries the exact ``ALTER PROFILE`` an
          operator would run. The tool never issues it: profiles are shared, so
          changing one affects accounts nobody selected, and Q4 decided that
          the tool never alters one.

        :mod:`sopuli.strategy` deliberately does not restate either refusal -- the
        second is that product's SQL, and a hint is a thing operators paste into a
        terminal.
        """
        ...

    def finish_rollover(self, account: str, *, current: Secret | None = None) -> ChangeResult:
        """End ``account``'s open rollover window now, or report there was none.

        ``changed: false`` where no window is open, which is invariant 9 and not
        caution: measured on 26ai, issuing the statement with no window open is
        accepted silently and changes nothing, so a driver that just issued it
        would report a change for every run that did nothing.

        ``current`` is the password to keep: the vault's ``current`` for `creds
        finish-rollover`, and for `creds apply --strategy direct` the password
        that call just set and verified, which is not promoted yet. A server
        that ends a window by name ignores it. MariaDB ends one only by being
        sent that value alone (#1271), and so reveals it, as
        :meth:`set_password` does.

        Called by ``creds apply --strategy direct`` **after** the change has been
        verified. Closing a window on a change nobody confirmed would leave an
        account whose old password has stopped working and whose new one is not
        known to work.
        """
        ...

    def close(self) -> None:
        """Release the connection. Called on every path, including failure."""
        ...


@dataclass(frozen=True)
class StatementResult:
    """What `sql run` got back from one statement (UC-3)."""

    #: The column names of a read. Empty for a write.
    columns: tuple[str, ...]
    #: The rows of a read, already in JSON form. Empty for a write.
    rows: tuple[tuple[JsonValue, ...], ...]
    #: The rows a read returned, or the rows a write changed.
    row_count: int
    #: A read stopped at ``max_rows``, or a value was cut at the LOB limit.
    truncated: bool
    #: The write was committed. A read never is.
    committed: bool
    #: Whether the guard passed. ``None`` for a read, or when there was no guard.
    guard_passed: bool | None


@runtime_checkable
class StatementRunner(Protocol):
    """A session that runs one statement in a guarded transaction (UC-3).

    Built by the Oracle, PostgreSQL, MySQL, MariaDB and SQL Server sessions.
    `sql run` refuses a product at plan time, by
    :func:`sopuli.driver.registry.require_command`, until its registry entry
    lists the command.
    """

    @property
    def connection_lost(self) -> bool:
        """A statement left the connection closed, such as on a call timeout.

        The session can run nothing more, and only ``close`` is safe to call.
        """
        ...

    def session_user(self) -> str:
        """The account this session is logged in as, as the server spells it."""
        ...

    def current_user(self) -> str:
        """The account the statement runs as. On PostgreSQL a role may start
        every session as another role (``ALTER ROLE … SET role``). On Oracle
        it is :meth:`session_user`."""
        ...

    def member_of(self, account: str) -> bool:
        """Whether the session's user holds ``account``'s privileges through
        role membership, directly or through other roles, compared by
        ``upper()``. On PostgreSQL a superuser is not counted: it gains
        nothing from ``account`` (#1690). On MySQL a role is an account, so
        the service account granted as a role counts, active or not (#1713).
        Oracle, MariaDB and SQL Server answer ``False``: there one account is
        never granted to another (UC-3 §2, #1728)."""
        ...

    def database_identity(self) -> tuple[str, str]:
        """Two names for the database the session reached, for the plan
        fingerprint: ``(DB_UNIQUE_NAME, CON_NAME)`` on Oracle,
        ``(system_identifier, current_database())`` on PostgreSQL, and
        ``(server_uuid, DATABASE())`` on MySQL, with ``server_uid`` on
        MariaDB, and ``(SERVERPROPERTY('ServerName'), DB_NAME())`` on SQL
        Server."""
        ...

    def check_statement(self, statement: Statement, *, timeout_ms: int) -> None:
        """Refuse a statement this target cannot run safely, a read or a
        write, before any statement runs on any target. On MySQL and MariaDB
        that is a write to a table whose engine has no transactions, which
        the rollback could not undo (#1713, Q3). On SQL Server it is a text
        the server reads as anything but one statement of the run's kind,
        because T-SQL needs no ``;`` between two (#1728, Q1). Oracle and
        PostgreSQL refuse nothing here: their servers refuse a second
        statement, and roll back every table. ``timeout_ms`` bounds what the
        check sends, as it bounds the statement. Raises
        :class:`~sopuli.sql.statement.StatementRefusedError`, or
        :class:`DriverError` where the check could not be made."""
        ...

    def run_statement(
        self,
        statement: Statement,
        *,
        guard: RowGuard | None,
        commit: bool,
        max_rows: int,
        timeout_ms: int,
    ) -> StatementResult:
        """Run ``statement`` and leave nothing behind unless it was meant to stay.

        A read runs in a read-only transaction and is rolled back; SQL Server
        has none, so there it is a transaction with ``XACT_ABORT ON`` that is
        always rolled back (#1728, Q2). A write is
        committed only when ``commit`` is true, the guard passes and the row
        count is above zero; otherwise it is rolled back. The read-only
        transaction and the rollback cover this statement's own transaction,
        not work an autonomous transaction committed. ``timeout_ms`` bounds the
        call; ``0`` means no bound. ``commit=True`` needs a ``guard``, or
        ``ValueError`` is raised before anything is sent. Raises
        :class:`DriverError`, with the server's code and message, for anything
        the server refuses, and for a session whose connection is lost.
        """
        ...


@runtime_checkable
class Provisioner(Protocol):
    """A session that reads, checks and provisions one account (UC-4).

    Built by the Oracle, PostgreSQL and MySQL sessions. :mod:`sopuli.provision` plans from what
    :meth:`observe_account` reads, and the steps run through
    :meth:`create_account` and :meth:`apply_action`.
    """

    def observe_account(self, account: str) -> Observed:
        """What the target holds for ``account``, looked up by ``upper()``.

        An account that does not exist is ``Observed(exists=False, ...)``,
        not an error. A dictionary view the session cannot read raises.
        """
        ...

    def check_provisionable(
        self,
        roles: frozenset[str],
        *,
        profile: str | None,
        tablespaces: frozenset[str],
        revokes: frozenset[str] = frozenset(),
        create: str | None = None,
        account: str | None = None,
        declared: frozenset[str] = frozenset(),
        desired: Desired | None = None,
        sets_default: bool = False,
        attributes: frozenset[str] = frozenset(),
    ) -> tuple[str, ...]:
        """What the target lacks for the run, one name each, such as
        ``"role ACME_APP_ROLE"``, ``"role ACME_APP_ROLE: no ADMIN OPTION"``,
        ``"tablespace ACME_DATA"`` or ``"profile ACME_APP_PROFILE"``.

        ``roles`` are the roles the run would grant, and ``revokes`` the roles
        it would revoke under ``roles_exact``; the session needs the right to
        grant each of both. ``create`` is the account the run would create:
        where a role or another principal already holds that name, the create
        cannot succeed, and it is named. ``account`` is the existing account
        the run would change, for a product that refuses some existing ones:
        on PostgreSQL a role with members is a group role, not an account
        (UC-4 §7.2). Oracle ignores it. ``declared`` is every account the
        config declares on this target, as ``user@host`` on MySQL: there a
        create is refused where the user exists at a host none of them names
        (UC-4 §7.3). Oracle and PostgreSQL ignore it. ``desired`` is the
        entry's whole declaration, and ``sets_default`` whether the plan has a
        ``default_role`` step: MariaDB reads both, since an account there has
        one default role, its plugin comes from the entry, and setting the
        default needs a right of its own (UC-4 §7.4). The other products
        ignore them. ``attributes`` are the subjects of the plan's
        ``attribute`` steps: SQL Server reads it, since its ``policy_flags``
        step needs ALTER ANY LOGIN, and a step held for the vault's record is
        not in it (UC-4 §7.5). An empty tuple means the target can be
        provisioned. The command turns a non-empty one into exit 5
        (invariant 4).
        """
        ...

    def create_account(self, account: str, secret: Secret, desired: Desired) -> None:
        """Create ``account`` with ``secret`` and ``desired``'s attributes, in
        one statement. The roles are granted afterwards, by
        :meth:`apply_action`."""
        ...

    def apply_action(self, account: str, action: Action, desired: Desired) -> bool:
        """Run one planned step, and say whether a statement was issued.

        A ``default_role`` step re-reads the account first and issues the
        statement only where :func:`sopuli.provision.default_roles_after`
        returns roles, so the caller can report ``changed`` truthfully. A
        revoke of a role the account no longer holds, in that exact spelling,
        returns ``False`` and issues nothing: the target state is reached
        already. Every other step issues its statement and returns ``True``.
        """
        ...


@runtime_checkable
class Driver(Protocol):
    """What opens sessions for one product.

    Small on purpose. Everything a command does happens through a
    :class:`Session`, so this is a factory, and what the registry returns after
    it imports a vendor client on first use.
    """

    def connect(self, target: ExpandedTarget, credential: Credential) -> Session:
        """Connect to ``target``.

        Raises :class:`AuthenticationError` when the credential is refused, and
        :class:`DriverError` for anything else that stopped the connection.
        """
        ...


@dataclass(frozen=True)
class Timeouts:
    """The two budgets, resolved, so that neither is a driver default.

    Together rather than as two loose integers because they are asymmetric in a
    way a caller has to be told about once -- a connection that times out has
    applied nothing, and a call that times out cannot say what it applied. Both
    numbers and the reasoning live in :mod:`sopuli.settings.registry`, which is
    where their built-ins are; the defaults here exist so that a caller with no
    resolved settings still gets the documented behaviour rather than the
    driver's own.

    Here rather than in a driver because the budgets belong to the run. Every
    driver receives the same two numbers and turns them into its own client's
    settings.
    """

    connect_s: int = DEFAULT_CONNECT_TIMEOUT_S
    query_s: int = NO_QUERY_TIMEOUT

    @property
    def call_timeout_ms(self) -> int:
        """The query budget in milliseconds, the unit the database clients take.
        ``0`` disables it, which is what :data:`NO_QUERY_TIMEOUT` already means --
        the units differ, the meaning does not."""
        return self.query_s * 1000


@dataclass(frozen=True)
class DriverContext:
    """What a driver is built from: everything that belongs to the **run**.

    P1 splits a driver's inputs in two. This half is the same for every target
    of a run: which environment, which correlation id, which budgets, and the
    config's ``runtime`` block, where a driver finds its client on this machine.
    :meth:`Driver.connect` takes the other half, which belongs to the target.

    Each driver module the registry names exports ``build_driver(context)``,
    which reads what it needs from here. So the CLI never names a vendor's
    driver class, and a second driver adds no code to the CLI.

    **``runtime`` has no default.** A caller that left it out would still
    type-check, and the Oracle driver would then look for Instant Client
    without ``runtime.oracle.client_lib_dir``. ``timeouts`` keeps its default,
    because :class:`Timeouts` holds the documented built-ins.
    """

    env: Mapping[str, str]
    correlation_id: str
    runtime: Runtime
    timeouts: Timeouts = field(default_factory=Timeouts)


def require_capability(
    scope: Scope,
    capability: str,
    *,
    target: str,
    hint: str | None = None,
    remedy: str | None = None,
) -> None:
    """Refuse unless ``scope`` reported ``capability`` (invariant 4).

    Called at **plan time**, before anything is written anywhere. The whole
    value of the capability model is that `--strategy rollover` against 18c
    fails while the plan is being printed rather than after two of five targets
    already have a new password. On 18c XE that run exits 5, with
    `error.category` ``capability``, `error.target_capability`
    ``password_rollover``, and the plan emitted with nothing done.

    ``hint`` is the caller's, because this function cannot write one. What to do
    instead of an absent capability depends entirely on which capability it was,
    and a generic "this target cannot do that" adds nothing an operator can act
    on -- which is what the style rule about hints is for. A caller with nothing
    useful to say passes nothing. ``remedy`` is
    :attr:`UnsupportedCapabilityError.remedy`.
    """
    if not scope.supports(capability):
        raise UnsupportedCapabilityError(capability, target=target, hint=hint, remedy=remedy)


class Cursor(Protocol):
    """The part of a database cursor a driver uses: ``oracledb``'s, psycopg's
    and PyMySQL's all have it.

    Structural, so a tier-0 test hands a driver a fake and the tier-1 lane
    hands it the client's, and neither has to know about the other.
    """

    def execute(self, statement: Any, parameters: Any = None, /) -> Any: ...

    def fetchone(self) -> Any: ...

    def fetchall(self) -> Any: ...


class ReadOnlyTargetError(DriverError):
    """A write was about to start on a session that cannot take one.

    P1 requires this **up front** rather than halfway through a statement: an
    Oracle physical standby opens ``READ ONLY``, a PostgreSQL standby is in
    recovery, and a MySQL replica runs with ``read_only``. Finding out at the
    statement means finding out after the run already decided this target was
    fine.

    Exit 1 with category ``database``, which is P5's established shape for a
    condition that has no number of its own. Adding a number to P5's table is a
    change to a contract schedulers branch on, and a standby does not warrant
    one.
    """

    category = "database"


def require_read_write(scope: Scope, *, target: str, hint: str) -> None:
    """Refuse a write where the driver found the session read-only.

    Each mutating method of a session calls this before it builds a statement.
    ``hint`` is the driver's, because what makes a session read-only, and so
    what to do about it, is the product's.

    An **unknown** ``read_write`` is not a refusal. A session that could not
    read its open mode, as an Oracle account without the documented grant on
    ``V$DATABASE`` cannot, would otherwise turn a missing grant into "this
    database is a standby", which is a worse diagnosis than the one the
    missing grant already produces. The server refuses a write to a standby
    on its own; this makes the refusal early and legible.
    """
    if scope.read_write is False:
        raise ReadOnlyTargetError(
            f'target "{target}" is {scope.open_mode or "read-only"} and cannot be written to',
            hint=hint,
        )


class ClosesConnection:
    """The ``close`` of a session that holds one client connection in
    ``connection``."""

    connection: Any

    def close(self) -> None:
        """Let the connection go. Safe twice, also after a close that raised."""
        connection, self.connection = self.connection, None
        if connection is not None:
            connection.close()
