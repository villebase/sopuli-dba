"""The ``sopuli`` command line.

Grammar is noun-verb (D2): ``sopuli <noun> <verb>``. Each noun is a
:class:`click.Group`, each verb a command inside it. Some verbs, such as the
``config`` verbs, ``target list`` and ``policy sample``, touch nothing outside the
file. Others open a socket to a store or a database, and some write through it.

These things about the structure are deliberate:

**The configuration is read by the boundary, not by the verbs.** A profile is
precedence layer 3 and can supply ``output``, so the file has to be read before a
run picks an emitter -- which is before any verb starts. :mod:`sopuli.invocation`
does it, and a verb asks ``run`` for the loaded config. A verb that read
its own would be one that could disagree with the settings the run resolved.

**Global options are declared in both parser positions, and resolved in one.**
click's group parser and verb parser never see each other's options, so
``--output`` is attached to the group *and* to every verb; both are layer 1 and
:mod:`sopuli.invocation` merges them through the one precedence resolver. The
safety flags are the exception -- ``--dry-run`` is accepted after the subcommand
only, and the group's copy is a trap that says so. A verb receives the resolved
:class:`~sopuli.invocation.Invocation` rather than the raw flags, so no command
can read a value that skipped the layers beneath it.

**Secrets never become options (invariant 1).** No command may take a password
as a command-line value — it is visible in ``ps`` and in the Windows process
list. Passwords arrive from stdin, a file, or a vault reference.
``tests/test_cli_smoke.py`` walks the command tree and fails if an option name
ever looks like a credential — with two exceptions it checks rather than trusts:
``--vault-token-file`` carries a *path*, and ``--vault-token`` exists only to be
refused (ADR-007).

**Some commands print a password on purpose.** ``policy sample --reveal`` and
the seen path of ``account reset-password`` are exceptions to invariant 2. The
guards that keep each one narrow live in :mod:`sopuli.output.policy_view` and
:mod:`sopuli.output.reset_view`. What lives here is the refusal to combine
``--reveal`` with ``--output json``.

**One command is not a run at all.** ``about`` prints compiled-in text:
no options, no configuration, no settings, no estate, no socket, and no
``--output json`` form. So it is the one command in this file without
:func:`~sopuli.invocation.global_options`, the one that receives no
:class:`~sopuli.invocation.Invocation`, and the one absent from the JSON
contract's ``command`` enum. That is the footing ``--version`` and ``--help``
stand on; what makes it a verb rather than a flag is that ``--version`` has to
stay one greppable line, and that a bare top-level command is D2's grammar
rather than an exception to it -- ``doctor`` is already that shape.
``tests/test_cli_precedence.py`` names it in ``NOT_A_RUN`` and then holds the
whole shape, so it cannot half-rejoin the machinery by accident.

**A mutating command goes through gates that are not its own.** Each one asks
:func:`sopuli.safety.refuse_if_readonly` before it opens anything. A verb that
changes a database asks again once the estate is loaded, because a target's
``readonly`` is known only then. ``lock break`` also asks
:func:`sopuli.lock.takeover.check_fenceable` before it reads the store and
:func:`sopuli.lock.takeover.plan_break` before it writes. Each gate is a decision
the command does not make locally. What is left in the verb is the order of the
gates, the confirmation, and the document.
"""

from __future__ import annotations

import getpass
import importlib
import io
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from contextlib import nullcontext, suppress
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from types import ModuleType
from typing import Any, Protocol, TypeVar, runtime_checkable

import click

from sopuli import (
    account_list,
    expire,
    os_keyring,
    policy_flags,
    preflight,
    reset,
    reset_record,
    sql_run,
    suspend,
    user_apply,
)
from sopuli import apply as apply_states
from sopuli import check as check_states
from sopuli import constraints as constraint_source
from sopuli import finish_rollover as windows
from sopuli import generate as staging
from sopuli import plan as plan_builder
from sopuli import repair as repair_module
from sopuli import report_accounts as report_states
from sopuli import report_history as history_states
from sopuli import report_privileges as privilege_states
from sopuli import rotate as rotation
from sopuli import status as status_states
from sopuli import strategy as strategies
from sopuli.admin import (
    PROMPT,
    AdminCredentialError,
    AskOncePerUser,
    RefReader,
    resolve_run_as,
    run_as_prompts,
)
from sopuli.admin import Resolved as AdminResolved
from sopuli.admin import forget as forget_typed
from sopuli.admin import resolve as admin_resolve
from sopuli.admin import store_name as admin_store_name
from sopuli.apply import SOURCES, Source
from sopuli.clock import as_utc, to_rfc3339, utc_now
from sopuli.compose_flow import ask_answers
from sopuli.config import (
    ROOT,
    ArgumentError,
    Binding,
    Config,
    ConfigError,
    ExpandedTarget,
    PasswordPolicy,
    Selection,
    binding_stores,
    dangling,
    filter_estate,
    parse_selector,
    refuse_undeclared_account,
    refuse_unknown,
    refuse_unknown_vaults,
)
from sopuli.config import delivery as delivery_config
from sopuli.config.bindings import check_oci_name, refuse_non_production_store
from sopuli.config.compose import next_steps as compose_next_steps
from sopuli.config.compose import render as render_compose
from sopuli.config.compose import validate_text
from sopuli.config.errors import KeyPath
from sopuli.config.expansion import declared_at
from sopuli.config.model import (
    Delivery,
    ExternalSecretRef,
    KubernetesSecretRef,
    Notify,
    PersonalAccountRule,
    Vault,
)
from sopuli.config.password_keys import declared_password_key, place_of
from sopuli.config.products import (
    account_key,
    account_matcher,
    fold_mysql_host,
    mysql_account,
    postgres_role_key,
    product_name,
    quoted_or_padded,
    tls_setting,
    typed_user,
)
from sopuli.config.scope import refuse_personal_on
from sopuli.config.secret_refs import SecretRef
from sopuli.config.selection import LeftOut, narrow, narrow_to_pairs
from sopuli.config.selection import select as select_targets
from sopuli.config.sharing import native_layouts, pinned_versions, unsure_layouts
from sopuli.config.targets import (
    MARIADB,
    MSSQL,
    MSSQL_STRICT,
    MYSQL,
    POSTGRESQL,
    USER_AT_HOST_TYPES,
)
from sopuli.config.vault_env import ADDR_FLAG, DEFAULT_STORE_VARIABLE
from sopuli.constraints import AccountConstraints, Constraints, reuse_restricted
from sopuli.delivery import DeliveryBackend, Handover, Receipt
from sopuli.diagnostics import (
    ADMITTED_CROSS_DECLARED,
    ADMITTED_REFUSED_ACCOUNT,
    ADMITTED_VENDOR_ACCOUNT,
    CONSTRAINTS_UNREAD,
    LOCK_LOST,
    LOCK_PATH_UNGUARDED,
    LOGIN_WARNING,
    LOW_ASSURANCE_ADMIN,
    PASSWORD_CHANGE_DATE_UNKNOWN,
    PASSWORD_GRACE_PERIOD,
    PASSWORD_NOT_REDRAWN,
    PASSWORD_REDRAWN,
    PRIVILEGE_AUDIT_UNREAD,
    PRODUCT_LIMIT_USED,
    PROFILE_UNREAD,
    ROLLOVER_LEFT_OPEN,
    ROTATION_UNCONFIRMED,
    VERSION_PRUNED,
    account_state_view_broken,
    admin_diagnostics,
    constraint_diagnostics,
    encryption_diagnostics,
    external_secret_not_refreshed,
    failed_login_block_unread,
    file_store_in_use,
    file_store_leftover,
    global_privileges_view_broken,
    guardrail_diagnostics,
    guardrail_pass_ahead,
    guardrail_refuses_ahead,
    handover_left_behind,
    identity_unchecked,
    install_diagnostics,
    kubectl_not_found,
    kubernetes_secret_not_written,
    lock_broken,
    lock_diagnostics,
    lockout_ended,
    no_reset_journal,
    no_reset_record,
    notification_unsent,
    promotion_failed,
    promotion_skipped,
    promotion_unconfirmed,
    promotion_withheld,
    refusing_targets,
    replicas_unreached,
    reset_journal_unread,
    reset_record_unwritten,
    role_not_resolved,
    rollback_reuse,
    rollover_caveat,
    second_method_unseen,
    unaddressable_lock_paths,
    unlistable_for_orphans,
    unlistable_stores,
    unread_for_orphans,
    vault_diagnostics,
    wallet_diagnostics,
    worse_encryption,
)
from sopuli.driver import guardrails
from sopuli.driver.clusters import (
    AvailabilityReplicas,
    ClusterIdentity,
    covered_databases,
    scope_and_claim,
)
from sopuli.driver.grants import PrivilegeSurvey, PrivilegeViewState
from sopuli.driver.mariadb.admin import RUN_AS_GRANT_HINT as MARIADB_RUN_AS_GRANT_HINT
from sopuli.driver.mssql.admin import DENIED_SECURITY, PARTIAL_READ, ROLE_LOOKUP_REMEDY
from sopuli.driver.mysql.admin import RUN_AS_GRANT_HINT as MYSQL_RUN_AS_GRANT_HINT
from sopuli.driver.mysql.password import VALUE_HINT as MYSQL_VALUE_HINT
from sopuli.driver.mysql_family.errors import COLUMN_ACCESS_DENIED, TABLE_ACCESS_DENIED
from sopuli.driver.oracle.wallet import survey as wallet_survey
from sopuli.driver.protocol import (
    ACCOUNT_LOCK_STATE,
    ACCOUNT_UNLOCK,
    ADMIN_REFUSED,
    ATTRIBUTE_SET,
    DEFAULT_MARGIN,
    EXPIRE_PASSWORD,
    FAIL,
    MUST_CHANGE_PENDING,
    OLD_DISCARD,
    OLD_KEEP,
    OLD_RETAIN,
    PASS,
    PASSWORD_EXPIRE,
    PASSWORD_ROLLOVER,
    PASSWORD_SET,
    PASSWORD_VALUE,
    PROFILE_MANAGEMENT,
    ROLLOVER_FINISH,
    STORED,
    UNAVAILABLE,
    VERIFY_BOTH,
    VERIFY_HASH,
    VERIFY_LOGIN,
    VERIFY_NONE,
    AccountAttributes,
    AccountChange,
    AttributeChange,
    AuditCoverage,
    AuthenticationError,
    DriverContext,
    DriverError,
    Encryption,
    InternalFaultError,
    PartialAccountChangeError,
    Scope,
    Session,
    Timeouts,
    UnsupportedCapabilityError,
    UserState,
    VerifyResult,
    password_value_hint,
    require_capability,
)
from sopuli.driver.registry import (
    DRIVERS,
    DriverNotImplementedError,
    driver_for,
    installed,
    require_command,
)
from sopuli.driver.survey import AccountSurvey, OptionalView, StateView, SurveyedAccount
from sopuli.exit_codes import ExitCode
from sopuli.extras import MISSING_MODULE, missing_kind
from sopuli.generate import Candidate, DocumentWrite
from sopuli.handover import deliver_then
from sopuli.install_shape import Component
from sopuli.install_shape import survey as install_survey
from sopuli.invocation import (
    GlobalOptions,
    Invocation,
    all_options,
    check_vault_token,
    global_options,
    global_options_config_optional,
    group_options,
    show_warnings,
)
from sopuli.keyring_change import (
    WHERE_SET,
    Change,
    check_name,
    delete_entry,
    read_value,
    set_entry,
)
from sopuli.keyring_survey import survey as keyring_survey
from sopuli.kubernetes_refresh import Refresh, describe, find_kubectl, refresh_all
from sopuli.kubernetes_secret import KubectlNotFoundError, SecretWrite, Wanted, write_all
from sopuli.kubernetes_secret import describe as describe_secret_key
from sopuli.lock.errors import LockDeniedError, LockError, LockStolenError
from sopuli.lock.inspect import declared_locks, mode_of, reset_region, resolvable_locks, survey
from sopuli.lock.inspect import discover as discover_locks
from sopuli.lock.keys import LockKey, acquisition_order, normalise_path, parse_lock_key
from sopuli.lock.manager import HeldLock, LockableStore, LockManager, describe_holder, lock_path
from sopuli.lock.record import current_holder
from sopuli.lock.takeover import (
    Nothing,
    Outcome,
    Take,
    break_lock,
    check_fenceable,
    plan_break,
)
from sopuli.material import environment as material_environment
from sopuli.material import resolve as resolve_material
from sopuli.material import strip_one_newline
from sopuli.notify import Facts as NotifyFacts
from sopuli.notify import registry as notify_registry
from sopuli.notify import render as render_notification
from sopuli.orphans import aliases as orphan_aliases
from sopuli.orphans import commands as orphan_commands
from sopuli.orphans import declared_by as orphans_declared_by
from sopuli.orphans import find as find_orphans
from sopuli.orphans import survey_prefix
from sopuli.output import history_view, privileges_view, report_view, sql_view, user_apply_view
from sopuli.output.about_view import render as render_about
from sopuli.output.account_list_view import build_result as build_account_list_result
from sopuli.output.account_list_view import render_account_list
from sopuli.output.account_list_view import summarise as summarise_account_list
from sopuli.output.apply_view import (
    HELD_NARROWED,
    HELD_SKIPPED,
    HELD_UNCONFIRMED,
    render_apply,
    render_source_table,
    repair_invocation,
    verification_json,
)
from sopuli.output.apply_view import build_result as build_apply_result
from sopuli.output.apply_view import summarise as summarise_apply
from sopuli.output.check_view import build_result, render_check, summarise
from sopuli.output.color import ColorChoice
from sopuli.output.config_view import (
    build_section,
    render_target_list,
    render_text,
    render_validation,
)
from sopuli.output.constraints_view import build_constraints, render_constraints
from sopuli.output.debug import logger
from sopuli.output.delivery_view import render_handover
from sopuli.output.doctor_view import build_target
from sopuli.output.doctor_view import render as render_doctor
from sopuli.output.document import Diagnostic, Error, RunDocument, Summary
from sopuli.output.emit import Emitter, echo_err, with_findings
from sopuli.output.expire_view import build_result as build_expire_result
from sopuli.output.expire_view import render as render_expire
from sopuli.output.expire_view import summarise as summarise_expire
from sopuli.output.finish_rollover_view import build_result as build_finish_result
from sopuli.output.finish_rollover_view import render_finish, render_window_table
from sopuli.output.finish_rollover_view import summarise as summarise_finish
from sopuli.output.generate_view import (
    FAILED,
    STAGED,
    VAULT_ONLY,
    WRITTEN,
    render_generate,
    render_promotion_table,
    render_write_table,
)
from sopuli.output.generate_view import build_result as build_generate_result
from sopuli.output.generate_view import summarise as summarise_generate
from sopuli.output.install_view import build as build_install
from sopuli.output.install_view import render as render_install
from sopuli.output.keyring_view import build as build_keyring
from sopuli.output.keyring_view import render as render_keyring
from sopuli.output.lock_view import (
    build_break_section,
    build_denied_section,
    build_lock_section,
    build_status_section,
    denied_entry,
    held_entry,
    render_break,
    render_status,
)
from sopuli.output.notices import render_notices
from sopuli.output.orphans_view import build_section as build_orphans_section
from sopuli.output.orphans_view import render as render_orphans
from sopuli.output.plan_view import render_plan
from sopuli.output.policy_view import build_section as build_policy_section
from sopuli.output.policy_view import describe_all, render_samples
from sopuli.output.preflight_view import caveat_notes, render_preflight
from sopuli.output.printable import printable
from sopuli.output.reset_view import audited_value, render_password
from sopuli.output.reset_view import build_result as build_reset_result
from sopuli.output.reset_view import render as render_reset
from sopuli.output.reset_view import summarise as summarise_reset
from sopuli.output.rotate_view import render_rotate, render_selection_table
from sopuli.output.status_view import build_result as build_status_result
from sopuli.output.status_view import render_status_table
from sopuli.output.status_view import summarise as summarise_status
from sopuli.output.stream import ENCODING, configure_streams
from sopuli.output.suspend_view import build_result as build_suspend_result
from sopuli.output.suspend_view import render as render_suspend
from sopuli.output.suspend_view import summarise as summarise_suspend
from sopuli.output.tty import is_a_terminal
from sopuli.output.vault_view import build as build_vault
from sopuli.output.vault_view import render as render_vaults
from sopuli.output.wallet_view import build as build_wallet
from sopuli.output.wallet_view import render as render_wallet
from sopuli.passwords import ByteLimit, generate, require_feasible
from sopuli.payload import (
    CURRENT,
    ORIGIN,
    PENDING,
    PREVIOUS,
    REACH_PASSED,
    REACH_SPENT,
    REACHED,
    RETAINING,
    ROLLOVER,
    merge,
    stage_layout,
)
from sopuli.personal import declared_on, policy_for, policy_named, rules_for
from sopuli.policy_flags import PolicyFlags
from sopuli.preflight import Finding
from sopuli.private_file import create_owner_only
from sopuli.safety import (
    ENCRYPTED,
    ENCRYPTED_CONNECTION,
    Confirmation,
    RefusedError,
    confirmation_demanded,
    encryption_required_at,
    for_estate,
    refuse_disallowed_method,
    refuse_if_nobody_to_ask,
    refuse_if_over_limit,
    refuse_if_readonly,
    refuse_run_as_unattended,
    refuse_unconfirmed,
)
from sopuli.secrets import Secret
from sopuli.sql.guard import row_guard
from sopuli.sql.statement import (
    Dialect,
    Statement,
    StatementKind,
    StatementRefusedError,
    classify_for,
)
from sopuli.status import Row
from sopuli.store import CasConflictError, SecretStore, StoreError, connect
from sopuli.store import registry as store_registry
from sopuli.store.credentials import (
    StoredSecret,
    read_secret,
    resolve,
    shown_version,
    stage_version,
)
from sopuli.store.credentials import apply_patch as write_credential
from sopuli.store.file import leftovers as file_store_leftovers
from sopuli.store.native_view import LayoutChangedError, NativeStagedStore
from sopuli.store.native_view import wrap as native_staged
from sopuli.store.protocol import (
    VERSIONING,
    NativeNames,
    PinnedVersionError,
    VersionHistory,
    VersionLimited,
)
from sopuli.store.survey import VaultReport
from sopuli.store.survey import survey as vault_survey
from sopuli.strategy import STRATEGIES
from sopuli.version import get_version

F = TypeVar("F", bound=Callable[..., Any])

CONTEXT_SETTINGS = {"help_option_names": ["-h", "--help"]}

#: Where a per-target finding's traceback goes under `--debug`.
FINDINGS = logger("finding")

#: Where `--debug` says why a unit was planned or left alone.
PLANNING = logger("plan")


def _narrow(config: Config, selection: Selection) -> Config:
    """:func:`~sopuli.config.selection.filter_estate`, saying under `--debug`
    which declared targets and bindings the selectors left out, and by which
    flag.

    The selection layer is pure, so it returns the reasons and this writes them.
    """
    narrowed, gone = narrow(config, selection)
    _log_left_out(gone)
    return narrowed


def _narrow_to_pairs(config: Config, pairs: Collection[tuple[str, str]]) -> Config:
    """:func:`~sopuli.config.selection.filter_to_pairs`, saying under `--debug`
    which bindings and targets the repair set left out."""
    narrowed, gone = narrow_to_pairs(config, pairs)
    _log_left_out(gone)
    return narrowed


def _log_left_out(found: Sequence[LeftOut]) -> None:
    for one in found:
        if one.account is None:
            PLANNING.debug("target %s left out by %s", one.target, one.flag)
        else:
            PLANNING.debug("%s on %s left out by %s", one.account, one.target, one.flag)


def _left_alone(account: str, target: str, state: str, detail: str) -> None:
    """Say under `--debug` why a verb did not act on a unit: its state and reason.

    Called where the verb decides, not where it reports, so the line sits
    beside the statements that led to the decision. An `ERROR` state, such as
    a guardrail refusing an account the operator named, reads "not acted on"
    rather than "left alone": the run reports it as a failure, not as a unit
    that needed nothing.
    """
    said = "not acted on" if state == check_states.ERROR else "left alone"
    PLANNING.debug("%s on %s %s: %s, %s", account, target, said, state, detail)


def help_with(**facts: str) -> Callable[[F], F]:
    """Fill ``{name}`` placeholders in a verb's docstring from code.

    click takes a verb's help from its docstring, and a docstring cannot be an
    f-string. Put this directly above the ``def``: the decorators above it copy
    the docstring when they wrap, so it must be filled before they run.
    """

    def apply(func: F) -> F:
        func.__doc__ = (func.__doc__ or "").format(**facts)
        return func

    return apply


#: `--force` on the application verbs. `02-oracle-privileges.md` section 4
#: numbers the guardrails.
GUARDRAIL_WAIVER_HELP = (
    "Waive account guardrails 2 to 5 and 7: a vendor-maintained account, the "
    "password file, an admin role, the deny list and the tool's own account. "
    "Nothing waives guardrails 1, 6, 8 and 9: an account the config does not "
    "declare, a superuser, a role the server reserves, and an account with a "
    "global privilege. The run document records every waiver."
)


#: The selectors that narrow targets. :func:`select_option` and
#: :func:`target_selector_options` share these three definitions, so the
#: estate commands and the `account` verbs cannot drift apart (#1204).
_SELECT_OPTION = click.option(
    "--select",
    "selectors",
    multiple=True,
    metavar="K=V[,K=V]",
    help="Keep only targets carrying every label given. Repeat for more labels.",
)
_TARGET_OPTION = click.option(
    "--target",
    "targets",
    multiple=True,
    metavar="NAME",
    help="Keep only this target. Repeat to add more.",
)
_GROUP_OPTION = click.option(
    "--group",
    "groups",
    multiple=True,
    metavar="NAME",
    help="Keep only targets in this group. Repeat to add more.",
)


def target_selector_options(func: F) -> F:
    """`--select`, `--target` and `--group`, for the `account` verbs.

    An `account` verb acts on the one account that `--account` names, or, in
    `account list`, filters by it. So it takes only the selectors that narrow
    targets, not `--account` or `--application` from :func:`select_option`.
    """
    return _SELECT_OPTION(_TARGET_OPTION(_GROUP_OPTION(func)))


def select_option(func: F) -> F:
    """The selectors, for the commands that act on the estate.

    Deliberately not in :func:`~sopuli.invocation.global_options`. ``config validate`` answers
    "does this file parse", which no selector narrows, and an option that
    silently means nothing on some of the commands carrying it is the same
    defect as ignoring one that does.

    That rule is also why an estate command takes all five, rather than a
    target-shaped set or an account-shaped set. An account selector narrows
    *targets* too, by dropping the ones left with no bindings
    (:func:`~sopuli.config.selection.filter_estate`), so `--account` on
    ``target list`` means "the targets where this account lives" rather than
    nothing at all -- and every command carrying the flags is narrowed by every
    one of them. The `account` verbs are the exception, with their own
    `--account`; see :func:`target_selector_options`.

    **Names are refused when they name nothing; labels are not.** `--select
    env=nosuch` is an empty run, because labels describe an estate that changes.
    `--target nosuch` is a typo, and the run that quietly did nothing and exited
    0 is how a scheduled rotation stops rotating without anybody noticing. See
    :func:`~sopuli.config.selection.refuse_unknown`.

    ``--app`` is an accepted alias for ``--application``, which
    ``01-configuration.md`` §3 has documented since before either existed.
    """
    # Applied innermost first, so `--help` lists them in the reverse order:
    # --select, --target, --account, --group, --application.
    for option in (
        click.option(
            "--application",
            "--app",
            "applications",
            multiple=True,
            metavar="NAME",
            help="Keep only this application entry's accounts. Repeat to add more.",
        ),
        _GROUP_OPTION,
        click.option(
            "--account",
            "accounts",
            multiple=True,
            metavar="NAME",
            help="Keep only this account, and the targets it lives on. Repeat to add more.",
        ),
        _TARGET_OPTION,
        _SELECT_OPTION,
    ):
        func = option(func)
    return func


def selected(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
) -> Selection:
    """The five flags as one value, with the labels parsed.

    Every command that narrows an estate does it identically, so the assembly is
    here rather than repeated ten times -- and the run document reports the set
    as given, which is only true if there is one object that *is* what was given.
    """
    return Selection(
        select=parse_selector(selectors),
        targets=targets,
        accounts=accounts,
        groups=groups,
        applications=applications,
    )


def describe_selection(selection: Selection) -> str | None:
    """How a lock record spells what this run was narrowed to.

    One line, in the flags the operator typed, because the record is printed at
    exit 7 to somebody deciding whether to wait for the holder or go and find
    them -- and "which part of the estate" is most of that decision. ``None``
    for an unnarrowed run, which the record then omits rather than carrying an
    empty string.

    Nothing in it is a value: label pairs and the names of things the
    configuration already declares.
    """
    parts = [f"{key}={value}" for key, value in selection.select]
    for flag, names in selection.flags():
        parts.extend(f"{flag}={name}" for name in names)
    return ", ".join(parts) or None


@click.group(context_settings=CONTEXT_SETTINGS)
@click.version_option(version=get_version(), prog_name="sopuli")
@group_options
@click.pass_context
def cli(
    ctx: click.Context,
    config_paths: tuple[Path, ...],
    output_mode: str | None,
    color_choice: str | None,
    profile_name: str | None,
    vault_token_file: Path | None,
    vault_token_given: bool,
    vault_addr: str | None,
    debug: bool,
) -> None:
    """Manage database account credentials with a vault as the master record."""
    # The group's copies of the global options are hidden and do nothing on their
    # own: they are stashed here for the verb, which resolves both positions
    # together (`sopuli.invocation`). A safety flag never arrives -- the group's
    # copy of it refuses before this runs. The explanation lives in a comment
    # rather than the docstring because the docstring is `sopuli --help`, and
    # naming a trap there would advertise a flag the help says you may not use.
    ctx.obj = GlobalOptions(
        config_paths=config_paths,
        output_mode=output_mode,
        color_choice=color_choice,
        profile_name=profile_name,
        vault_token_file=vault_token_file,
        vault_token_given=vault_token_given,
        vault_addr=vault_addr,
        debug=debug,
    )


def about_refusals(given: GlobalOptions) -> list[str]:
    """Which group-level options were written that ``about`` cannot honour.

    `about` takes no options of its own, but the group's parser accepts the
    global ones before any subcommand -- so they arrive on
    :class:`~sopuli.invocation.GlobalOptions` whether or not the command has any
    use for them. Dropping them would be the failure `config show` refuses for a
    selector it cannot apply, and for the same reason: the run looks like it did
    what was asked. So they are refused instead, by name.

    ``--color`` is absent because it is the one this command honours.
    ``--dry-run`` is absent because the group's copy refuses for itself
    (:func:`~sopuli.invocation.trailing_only`) before this runs, and
    ``--vault-token`` because :func:`~sopuli.invocation.check_vault_token` owns
    a better message for it than a list of flag names -- ADR-007's, naming every
    source that does work.
    """
    written = []
    if given.config_paths:
        written.append("--config")
    if given.output_mode is not None:
        written.append("--output")
    if given.profile_name is not None:
        written.append("--profile")
    if given.vault_token_file is not None:
        written.append("--vault-token-file")
    if given.vault_addr is not None:
        written.append(ADDR_FLAG)
    if given.debug:
        written.append("--debug")
    return written


@cli.command("about")
@click.pass_obj
def about(options: GlobalOptions | None) -> None:
    """Show the sopuli-dba banner, tagline, and project links.

    The text is built into the tool, so it is the same on every machine and
    every run. The command reads no configuration, opens no socket, and says
    nothing about the installation. `doctor` reports backends, drivers,
    versions and reachability.

    The command takes `--color` before the verb: `sopuli --color never about`.
    It refuses every other global option, including `--output json`, because
    this screen has no JSON form. Printing text after a request for JSON would
    ignore the request silently, and the tool never does that.
    """
    # Not a run, so not decorated with `global_options` and given no
    # `Invocation`. It resolves no settings, has nothing to report and no
    # `--output json` form to be the machine half of -- the same footing
    # `--version` and `--help` stand on. `tests/test_cli_precedence.py` names it
    # there rather than exempting it silently.
    #
    # A verb rather than a flag, twice over. `--version` must stay one greppable
    # line a script can parse, so the banner could not go there; and a
    # root-level `--about` would be an exception to D2's noun-verb grammar for
    # no gain, where a bare top-level command is not one -- `doctor` is already
    # that shape.
    #
    # `--color` is read off the group's `GlobalOptions` rather than declared
    # here, because the verb takes no options at all. Ignoring it instead would
    # leave a documented flag silently inert on the one screen in the tool that
    # is mostly colour. `options` is `None` only for a caller that invoked this
    # command outside the group, which no real run does.
    given = options or GlobalOptions()
    # Invariant 1 does not stop being true because the command is trivial: the
    # token is in `argv` and visible in `ps` either way, and exiting 0 over it
    # would be ADR-007's worst case -- accepting the flag and doing nothing.
    # The group's position is the only one there is here, so the verb's is empty.
    check_vault_token(given, GlobalOptions())
    if written := about_refusals(given):
        raise click.UsageError(
            f"{', '.join(written)} cannot be honoured by `about`, which is not a run:\n"
            "       about prints compiled-in text: no configuration, no "
            "settings, no machine-readable form\n"
            "       --color is the one exception, and it is read in this same "
            "position"
        )
    choice = ColorChoice(given.color_choice or ColorChoice.AUTO)
    Emitter(color_choice=choice).emit_text(render_about())


@cli.group("config")
def config_group() -> None:
    """Inspect and validate configuration."""


@config_group.command("show")
@click.option(
    "--resolved",
    is_flag=True,
    default=False,
    help="Show what the tool would act on: expanded targets and their bindings.",
)
@click.option(
    "--explain",
    is_flag=True,
    default=False,
    help="Show every effective setting and the layer it came from.",
)
@select_option
@global_options
def config_show(
    resolved: bool,
    explain: bool,
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    run: Invocation,
) -> str:
    """Show the effective configuration.

    The command has two views. Without `--resolved` it shows the configuration
    as loaded, after every `--config` file is merged, so you can check that the
    YAML says what you meant. With `--resolved` it expands the target sets and
    shows each account's secret ref, so you can see what the tool would act on.

    `--explain` shows where each setting came from. It works the same in both
    views, because a setting has a source whether or not targets are expanded.
    A selector such as `--select` needs `--resolved`, because there is nothing
    to filter until the targets are expanded.

    The command opens no connection to a vault or a database, so it is safe to
    run against a production config from a laptop. A secret ref is an address,
    never a value.

    A config file that cannot be loaded exits 9, and the error names the
    problem.
    """
    # The boundary reads the file before this runs, and a bad one never reaches
    # here: the exit handler in `sopuli.invocation` emits the run document and
    # exits 9 (J7). That happens in one place rather than once per verb, which is
    # why this command asks `run` for a configuration instead of loading one.
    document = run.document

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    if not selection.is_everything and not resolved:
        # Silently ignoring a filter is the failure P3 refuses for unknown keys,
        # for the same reason: the run looks like it did what was asked. There is
        # nothing to filter in the declared view -- it shows the file, and the
        # estate a selector narrows does not exist until `--resolved` builds it.
        #
        # A UsageError rather than a ConfigError, because nothing is wrong with
        # the configuration: two options that each parsed do not form a valid
        # request. That puts it on exit 2 with no document, which is J7's rule --
        # and keeps exit 9 meaning "your file is wrong" for a consumer that
        # branches on it.
        raise click.UsageError(
            "a selector has nothing to filter without --resolved\n"
            "       the declared view shows the file; the estate a selector "
            "narrows is --resolved"
        )

    paths = run.sources
    config = _narrow(run.config, selection)

    reached = len(config.expanded_targets)
    document.selection = selection.as_json() or None
    document.config = build_section(paths, config, run.declared, resolved=resolved)
    if explain:
        # The same data the JSON document already carries, widened: `--explain`
        # means "show everything you consulted", built-in defaults included.
        document.options = all_options(run)
    document.finish(
        ExitCode.SUCCESS,
        Summary(total=reached, ok=reached, changed=0, failed=0),
    )
    return render_text(
        paths,
        config,
        resolved=resolved,
        match=selection.select,
        settings=run.resolved if explain else {},
    )


@cli.group("target")
def target_group() -> None:
    """Inspect the estate."""


@target_group.command("list")
@select_option
@global_options
def target_list(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    run: Invocation,
) -> str:
    """List the targets the configuration expands to.

    A target set is a template that generates targets. This command shows the
    targets it generates, so before a rotation you can see how many databases
    the rotation will change, without counting rows in a binding table. It
    always shows the expanded list, so it has no `--resolved` flag; `config
    show` shows the template.

    Like the `config` verbs, it opens no connection, so it is safe to run
    against a production config from a laptop. It says which targets exist,
    not which can be reached. `doctor` connects and answers that.
    """
    # A bad config file never reaches here, for the reason `config show` gives:
    # the boundary reads it, and its exit handler emits the document on exit 9
    # (J7).
    document = run.document

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    paths = run.sources
    config = _narrow(run.config, selection)

    reached = len(config.expanded_targets)
    document.selection = selection.as_json() or None
    # The same `config` section `config show --resolved` emits, deliberately.
    # It is one estate, and a second JSON shape for it would be two answers to
    # one question -- exactly what invariant 12 exists to prevent. The cost is
    # that `bindings` rides along where the text view has no column for it,
    # which is the cheaper of the two mistakes.
    document.config = build_section(paths, config, run.declared, resolved=True)
    document.finish(
        ExitCode.SUCCESS,
        Summary(total=reached, ok=reached, changed=0, failed=0),
    )
    return render_target_list(paths, config, match=selection.select)


@cli.command("doctor")
@select_option
@click.option(
    "--check-privileges",
    is_flag=True,
    help="Also report grants the service account holds and does not need, and grants it lacks.",
)
@global_options
def doctor(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    check_privileges: bool,
    run: Invocation,
) -> str:
    """Check that every target can be reached, and report what it is.

    The command connects to every target and changes nothing. Everything the
    `creds` verbs need either works here, or the output says why it does not.
    It takes no lock, so a `doctor` that runs every hour never blocks a
    rotation.

    A target that cannot be reached is a finding, and the command goes on to
    the next target. Each failure gets its own entry in `targets[]`, with the
    vendor code and the server's own message. An unreachable target makes the
    run exit 1, unless a configured driver or backend is missing, which is
    exit 9. A target refused because of how it is set up makes the run exit 9,
    after every target is checked. That covers a target that refused the
    login, such as one whose admin is SYS, and one that answered and was then
    refused, such as a PostgreSQL admin that is a superuser.

    The command reports the install on every run, not only when something is
    wrong: which backends and drivers this build can serve, which the config
    asks for, and where the two differ. The output is often kept as audit
    evidence, so it has to show that nothing is missing, as well as what is.
    A configured component that this machine cannot serve makes the run exit 9.
    `config validate` only warns about the same thing and exits 0, because the
    file itself is valid.

    For an estate that uses `auth: external`, the command checks the Oracle
    wallet first. A wallet that is missing or cannot be read fails the
    connection with an Oracle login error. That error points to the account
    and the password, not to the file permissions, so the command reports the
    wallet problem before it connects. The wallet check only warns; each
    target's connection decides the result.

    For a config whose vaults or targets read a credential from the OS
    keyring, the command shows which keyring it uses and whether each of those
    entries is there. Like the wallet check, this changes no exit code: a
    missing entry also fails the vault or target that needs it.

    `--check-privileges` warns and never fails. An over-granted account is
    someone else's problem to fix, and a failing `doctor` would block the
    person who ran it, perhaps during an incident, over something they did not
    cause. A missing grant is a finding
    about readiness: reporting it here stops it appearing later as several
    unrelated failures. The check is behind a flag because it costs several
    reads per target, and on Oracle one probe per documented grant. The output
    also lists what the check could not see: a view it was refused, and the
    entries of the must-not-grant list that no view it can read covers.
    Reporting grants does not enforce anything; the account guardrails of the
    mutating verbs do that.
    """
    # Help text stays ASCII, which is P4's rule: `tests/test_cli_smoke.py` fails
    # the build on a section sign reaching a Windows console.
    document = run.document

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    # Before anything connects, because it is the half of the answer that needs
    # no network -- and because a driver this machine does not have is the reason
    # every target below it is about to be unreachable.
    shape = install_survey(config)
    document.install = build_install(shape)
    # From the survey, never recomputed. "Missing" has to mean the same thing in
    # the section and in the diagnostics of one document, and two functions
    # working it out separately is how it stops meaning the same thing.
    document.diagnostics.extend(install_diagnostics(shape))

    # Before the connections, for the reason the install survey is: it is the
    # half of the answer that needs no network, and it explains the login error
    # the targets below are about to produce if the wallet is the reason.
    wallet = wallet_survey(config.expanded_targets, tns_admin=os.environ.get("TNS_ADMIN"))
    if wallet is not None:
        document.wallet = build_wallet(wallet)
        document.diagnostics.extend(wallet_diagnostics(wallet))

    # Before the vaults and the targets, for the wallet's reason: a vault token
    # or an admin password may be one of these entries.
    keyring = keyring_survey(config)
    if keyring is not None:
        document.keyring = build_keyring(keyring)

    # Over `config.vaults` and not the filtered estate: `--select` narrows which
    # *targets* are surveyed, and a store serving a target this run excluded is
    # still a store the configuration declares. `filter_estate` only ever removes
    # expanded targets and their bindings, so there is nothing here for it to
    # narrow anyway -- and reporting a store as absent because nobody selected a
    # target that happened to use it would be alarming and wrong.
    # Into the run's own client map, so a target whose admin credential
    # lives in a surveyed store reuses this login rather than making a second.
    vaults = vault_survey(
        config.vaults, env=os.environ, token_file=run.vault_token_file, cache=run.stores
    )
    document.vaults = [build_vault(report, error=_vault_error(report)) for report in vaults]
    document.diagnostics.extend(vault_diagnostics(vaults))
    # The survey opens the stores itself, so a file store it opened is warned
    # about here rather than in `_stores_for`.
    for vault in config.vaults:
        if vault.name in run.stores:
            _warn_if_file_store(vault, run)
    # Only doctor looks for the temporary files a write left (#1430). From the
    # config, so a file store the survey could not open is looked at too.
    for found in file_store_leftovers(config.vaults, now=utc_now()):
        for leftover in found.files:
            run.document.warn_in_text(file_store_leftover(found.stores, leftover))

    client = _client_report(config)
    examined = [
        _examine(target, run, config, privileges=check_privileges)
        for target in config.expanded_targets
    ]
    entries = [entry for entry, _ in examined]
    for warning in _replicas_unreached(run):
        run.document.warn_in_text(warning)

    document.targets = entries
    refused = sum(1 for _, was_refused in examined if was_refused)
    # A target the server refused at login is refused, not unreachable: each
    # target is counted once.
    unreachable = sum(
        1 for entry, was_refused in examined if not entry["reachable"] and not was_refused
    )
    unreachable_vaults = sum(1 for report in vaults if not report.reachable)
    # A refused target cannot be used either, so it is a target that failed.
    # `failed` counts both kinds; the exit code tells them apart.
    failed = unreachable + refused
    document.finish(
        _doctor_exit(shape.missing, unreachable, unreachable_vaults, refused=refused),
        Summary(total=len(entries), ok=len(entries) - failed, changed=0, failed=failed),
    )
    sections = [*render_install(shape)]
    if wallet is not None:
        sections.extend(render_wallet(wallet))
    if keyring is not None:
        sections.extend(render_keyring(keyring))
    sections.extend(render_vaults(list(vaults)))
    return "\n".join(
        [*sections, render_doctor(entries, client=client), *render_notices(_admin_notices(run))]
    )


def _read_replicas(session: AvailabilityReplicas, target: str, run: Invocation) -> tuple[str, ...]:
    """Read a SQL Server target's Availability Group replicas into
    ``run.replicas``, for :func:`_replicas_unreached` (#1550). Returns a note
    for the target where nothing can be compared, and none otherwise.

    The read feeds a warning only, so a failed read is a note, never the
    target's failure. The target's own ``ServerName``, which
    :func:`~sopuli.driver.clusters.claim` kept in ``run.clusters``, has to be
    among its replicas' names: a server renamed after its group was made, or
    one whose name was not read, would otherwise count itself as missing.

    The target was reached either way, so its own name is recorded first,
    before the read: a peer that lists it must not call it unreached because
    this target's own read failed or did not match."""
    own = next((name for name, claimed in run.clusters.items() if claimed == target), None)
    if own is not None:
        run.instance_names[target] = own
    try:
        names = session.availability_replicas()
    except DriverError as error:
        # The number or the kind alone, never the server's words, as W073.
        return (
            f"{target}: its Availability Group replicas could not be read, so "
            f"SOPULI-W076 was not checked: {error.code or type(error).__name__}",
        )
    if names and (own is None or own.upper() not in {name.upper() for name in names}):
        return (
            f"{target}: its ServerName is not among its Availability Group's replicas "
            f"({', '.join(names)}), so SOPULI-W076 was not checked",
        )
    run.replicas[target] = names
    return ()


def _replicas_unreached(run: Invocation) -> list[Diagnostic]:
    """`SOPULI-W076` for each SQL Server target that is a replica of an
    Availability Group with a replica no target of this run reached (#1538,
    decision 4; #1550).

    A replica's name, from ``sys.availability_replicas``, is the server's
    name, compared with each reached SQL Server target's
    ``SERVERPROPERTY('ServerName')``, folded by ``upper()`` (invariant 5).
    Only SQL Server targets' names count: another product's identity is not
    a server name. The target's own name is among its replicas, checked when
    it was read (:func:`_read_replicas`), so it never counts as missing."""
    reached = {name.upper() for name in run.instance_names.values()}
    found: list[Diagnostic] = []
    for target, names in run.replicas.items():
        missing = [name for name in names if name.upper() not in reached]
        if missing:
            found.append(replicas_unreached(target, missing))
    return found


def _vault_error(report: VaultReport) -> Error | None:
    """A store that could not be opened, as the document's ``error`` object.

    ``None`` for a store that answered, however it answered. ``degraded`` is a
    status and not an error, and attaching one would make a sealed vault look
    like a failure of this run rather than a state of that vault.

    The exception's own ``category`` and ``code`` survive, which is the whole
    reason :class:`~sopuli.store.survey.VaultReport` carries the exception rather
    than a string: a missing backend is ``SOPULI-20001`` and a refused login is
    exit 6, and re-deriving either from a message is how they stop agreeing with
    the rest of the document.
    """
    if report.failure is None:
        return None
    return _finding(report.failure)


def _refused_for_setup(entry: dict[str, Any], error: Exception | None = None) -> bool:
    """Whether the server refused this target over its setup (#1062).

    Three cases, each of which a mutating verb refuses at exit 9; ``doctor`` is
    the check of the setup, so it says *fix the configuration* too:

    * an error that asks for exit 9 after the session opened, such as
      ``SOPULI-20007`` (a PostgreSQL superuser admin, or a MySQL admin that
      can use ``SYSTEM_USER``);
    * an error that asks for exit 9 at login and carries the server's own code,
      such as ORA-28009 (SYS as the admin) or PostgreSQL's 3D000 (no such
      database) -- :func:`_server_answered`;
    * an assertion that does not hold: a target that claims a scope or
      container it is not, which ``doctor`` reports rather than raises.

    An error at login with no server code stays exit 1's case, whatever it asks
    for: an admin password that is not set, or an Instant Client that will not
    load, happens before any server is asked.

    Decided from the exception, not from the serialised ``category``: an error
    says for itself which exit it is, and a ``config`` category does not always
    mean exit 9.
    """
    asks_for_9 = error is not None and getattr(error, "exit_code", None) == ExitCode.CONFIG_INVALID
    if not entry["reachable"]:
        return asks_for_9 and _server_answered(error)
    if asks_for_9:
        return True
    asserted = entry.get("asserted")
    return bool(asserted and asserted.get("matches") is False)


#: A code the server itself sends: Oracle's ``ORA-nnnnn``, or a five-character
#: PostgreSQL SQLSTATE. Not ``DPI-`` or ``DPY-``, which the Oracle client
#: library raises on this side of the wire, and not the tool's ``SOPULI-``.
_SERVER_CODE = re.compile(r"ORA-\d{5}|[0-9A-Z]{5}")

#: The two SQLSTATEs the PostgreSQL driver assigns itself, for a connection with
#: no reply to read: ``08001`` where none was established, ``08006`` where one
#: was lost (`driver/postgres/errors.py`). Every other code there is the
#: server's, sent or read from its own message. Neither exits 9 today; they are
#: named so that one never could count as a server's answer.
_CLIENT_SQLSTATES = frozenset({"08001", "08006"})


def _server_answered(error: Exception | None) -> bool:
    """Whether ``error`` carries a code the server sent, so the server was asked.

    A driver keeps the vendor code on the error (CLAUDE.md: an ORA- code is never
    swallowed). A failure before any server is asked, such as an unset admin
    password, has none.
    """
    code = getattr(error, "code", None)
    if not isinstance(code, str) or code in _CLIENT_SQLSTATES:
        return False
    return _SERVER_CODE.fullmatch(code) is not None


def _doctor_exit(
    missing: Sequence[Component], unreachable: int, vaults_down: int = 0, *, refused: int = 0
) -> ExitCode:
    """Which failure this run is, when it is several.

    **Install shape wins over everything else**, and the order is most of this
    function. A configured driver this machine does not have makes every target
    under it unreachable, so the two findings arrive together and only one of
    them names something the reader can go and fix. Reporting exit 1 there would
    point at twenty databases and away from the one `pip` line. A missing
    *backend* does the same to every store below it.

    **An unreachable vault fails the run, at exit 1, the same as an unreachable
    target.** Not a softer verdict, and if anything it deserves a harder
    one: the vault is master and the direction is always vault to database
    (invariant 6), so a store nobody can reach is an estate on which no `creds`
    verb can do anything -- a wider outage than one dead database rather than a
    narrower one. It shares exit 1 rather than taking a number of its own
    because P5's set has none for it, and inventing one here would be answering
    a cross-cutting question as a side effect of a section.

    **A degraded vault does not, and neither does a skewed clock.** Something
    answered in both cases, and the run is not over: a sealed store is somebody
    to page, and a clock outside tolerance is a hazard this run did not create
    and cannot fix. Both are `SOPULI-W010` and `SOPULI-W009` in the diagnostics
    array, which is decision P5's answer for over-granted accounts applied to
    the same shape of question -- a `doctor` that exited non-zero over them
    would block the person who ran it, mid-incident, over a condition they did
    not cause.

    **Exit 9 and not 1**, which is E5's number rather than a new one: a missing
    backend is already ``config`` / exit 9 when a command resolves one, and P5's
    exit 9 already means *fix your configuration, not your command line*. Having
    `doctor` report the same condition with a different number would give the
    tool two answers to one question. The estate is not at fault and the config
    is valid -- what is incomplete is this machine, which is exactly the half of
    exit 9 the recipe in ``03-json-output.md`` §6 already routes to a human.

    ``summary`` is untouched by all of this and still counts **targets**. Neither
    an install-shape failure nor a dead vault is a target that failed, and
    inflating ``failed`` to make the exit code look derivable would put a number
    in the document that no entry in ``targets[]`` accounts for. So the exit code
    is deliberately not a function of the summary, and a consumer that wants to
    know why a run failed reads the sections rather than the arithmetic.

    **A target refused over its setup is exit 9 too** (#1062), after every
    target is surveyed, whether the server refused the login or the target
    answered first (:func:`_refused_for_setup`). A mutating verb refuses that target at exit
    9, so a ``doctor`` used as a gate must not pass it, and exit 9 says *fix the
    configuration*, which is the fix. It wins over exit 1 for an unreachable
    target or store, as install shape does: both are in the document either
    way, and the exit names the one that no retry will clear. Unlike the other
    two, a refused target is a target that failed, so ``summary.failed`` counts
    it.
    """
    if missing or refused:
        return ExitCode.CONFIG_INVALID
    return ExitCode.SUCCESS if unreachable == 0 and vaults_down == 0 else ExitCode.FAILURE


def _client_report(config: Config) -> dict[str, Any]:
    """What this machine can reach, before any target is tried.

    Each driver that is installed or that the config declares writes its own
    lines, through the ``client_report(env=, runtime=)`` its registry module
    exports, in :data:`DRIVERS` order. An installed driver is asked with no
    target of its type, because these lines work with nothing else set up.

    A driver that will not import, or whose report raises, is reported rather
    than raised: `doctor` is the command that must survive its own subject being
    broken, and the install section already names an extra that is missing. A
    driver this build has no module for writes nothing here: the install section
    reports it as ``not_implemented``.
    """
    declared = {expanded.target.type for expanded in config.expanded_targets}
    report: dict[str, Any] = {}
    for kind, driver in DRIVERS.items():
        if kind not in declared and not installed(driver):
            continue
        try:
            # Through the registry's own entry rather than a second copy of the
            # module path: one place knows which module pulls the client in.
            module = importlib.import_module(driver.module)
        except ImportError as error:
            FINDINGS.debug("finding from %s", type(error).__name__, exc_info=error)
            if isinstance(error, ModuleNotFoundError) and (
                missing_kind(
                    error, module=driver.module, provides=driver.provides, extra=driver.extra
                )
                == MISSING_MODULE
            ):
                continue
            report[kind] = "not loaded"
            report[f"{kind}_detail"] = str(error).splitlines()[0]
            continue
        try:
            report.update(module.client_report(env=os.environ, runtime=config.runtime))
        except Exception as error:  # noqa: BLE001 -- a broken driver is the finding
            FINDINGS.debug("finding from %s", type(error).__name__, exc_info=error)
            report[kind] = "no report"
            report[f"{kind}_detail"] = str(error).splitlines()[0]
    return report


def _declared_on(bindings: Iterable[Binding], target: str) -> tuple[str, ...]:
    """Each account ``bindings`` bind on ``target``, once, in the order they are
    declared."""
    return tuple(dict.fromkeys(binding.account for binding in bindings if binding.target == target))


def _examine(
    target: ExpandedTarget, run: Invocation, config: Config, *, privileges: bool = False
) -> tuple[dict[str, Any], bool]:
    """One target: connect, report what it is, and always close.

    Returns the ``targets[]`` entry, and whether the target was refused for its
    setup (:func:`_refused_for_setup`). The second is decided here, where the
    exception is still in hand, because the entry keeps only its serialised
    form.
    """
    started = time.monotonic()
    session = None
    try:
        # Getting in, which is what `reachable` reports.
        try:
            session = _open_session(target, run, config, scope_only=True)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            unreached = build_target(
                target,
                connected=False,
                error=_finding(error),
                duration_ms=_elapsed(started),
                warnings=_reach_warning(error),
            )
            return unreached, _refused_for_setup(unreached, error)

        # Finding out what it is, which can fail on a connection that is fine:
        # a dictionary view this account cannot read, or a probe that could not
        # be answered. Reporting that as unreachable would send somebody to the
        # listener over a grant, so the two are separate. The cluster is
        # claimed here, after the scope, for the same reason: a refused or
        # failed claim is about a target that answered.
        warnings: tuple[str, ...] = ()
        audit = None
        # The scope as read, kept for an entry whose audit then fails: its
        # `asserted` must still say whether the target is the container it
        # claims, because that decides the exit code.
        found: Scope | None = None
        try:
            scope, caveats = _claim(session, target.name, run, in_text=False)
            found = scope
            warnings += caveats
            if isinstance(session, AvailabilityReplicas):
                warnings += _read_replicas(session, target.name, run)
            if privileges:
                audit = session.privileges(accounts=_declared_on(config.bindings, target.name))
                # Folded into the scope the entry already carries rather than
                # added beside it, because `scope.over_granted` is where the run
                # schema puts this, and two places for one fact are two things
                # that can disagree.
                scope = replace(scope, over_granted=audit.over_granted)
                # The findings alone would be a report that reads as complete
                # whatever it managed to look at. `caveats()` is what stops
                # `over_granted: []` meaning both "nothing is over-granted" and
                # "the view that would have said so was refused".
                warnings += audit.caveats()
        except Exception as error:  # noqa: BLE001 -- also a per-target finding
            # With what was found before the failure: a skipped cluster check
            # is still worth saying when the audit after it failed.
            failed = build_target(
                target,
                connected=True,
                scope=found,
                error=_finding(error),
                duration_ms=_elapsed(started),
                warnings=warnings,
            )
            return failed, _refused_for_setup(failed, error)
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()

    entry = build_target(
        target,
        connected=True,
        scope=scope,
        duration_ms=_elapsed(started),
        warnings=warnings,
        privileges=audit,
    )
    return entry, _refused_for_setup(entry)


def _timeouts(run: Invocation) -> Timeouts:
    """The run's own budgets, not the driver's defaults.

    Both keys, which is the whole point of the function. Each is a documented
    setting with a precedence chain behind it, and a command that resolved one
    and then connected on the built-in anyway would have a key that looks
    configured and does nothing. `doctor` is also the command most likely to be
    pointed at something unreachable, which is exactly when `connect_timeout_s`
    matters. `db.query_timeout_s` becomes `Timeouts.query_s`, and from there
    `Connection.call_timeout`.

    **Passing it does not change what the tool imposes**, and that is why passing
    it is safe (decision #360). The built-in stays `NO_QUERY_TIMEOUT`, for the
    reason stated where that constant lives: a call timeout cancels the round
    trip without undoing what the server did with it, `ALTER USER` is not
    transactional, and a rotation cut off at the wrong moment leaves a run that
    cannot say whether the password changed -- the one state invariant 7 has no
    answer for. What the key changes is that an operator can *reach* that state
    on purpose, which `01-configuration.md` §5 says is theirs to choose.

    Absent means the built-in, for both, and `Timeouts` already holds those two
    numbers -- so an :class:`Invocation` built without resolution (a test, the
    preliminary one) gets the documented behaviour rather than a zero.
    """
    fallback = Timeouts()
    connect = run.resolved.get("db.connect_timeout_s")
    query = run.resolved.get("db.query_timeout_s")
    return Timeouts(
        connect_s=int(connect.value) if connect is not None else fallback.connect_s,
        query_s=int(query.value) if query is not None else fallback.query_s,
    )


def _elapsed(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


def _as_error(error: Exception) -> Error:
    """A failure as the document's ``error`` object, keeping the vendor code."""
    # First line only. A driver error's `message` keeps the server's own wording
    # and a client one carries whatever `oracledb` said -- which runs to
    # several lines including a documentation link. A survey puts one line per
    # target beside a table, so the rest belongs in the hint where it already is.
    # The trim also keeps a password verify function's own message, which is on
    # the second line of an ORA-28003 and can quote part of the password, out of
    # every run's `error.message`. Joining the lines would undo that.
    message = getattr(error, "message", None) or str(error)
    # `"".splitlines()` is `[]`, so indexing it raises on an exception carrying no
    # message -- `Exception()`, or a vendor client raising a bare class. Reachable
    # from every target and from every store. The class name
    # is the only information left, and it beats an empty string: that reads as
    # the tool having lost the reason rather than there never having been one.
    lines = message.splitlines()
    return Error(
        category=getattr(error, "category", "database"),
        message=lines[0] if lines else type(error).__name__,
        hint=getattr(error, "hint", None),
        code=getattr(error, "code", None),
        retryable=getattr(error, "retryable", None),
    )


def _finding(error: Exception) -> Error:
    """:func:`_as_error` for an error a verb reports and does not raise, with its traceback.

    A finding, a pre-flight warning, a reset record that could not be written:
    each is reported, and the run goes on. So the traceback the wrapper in
    :mod:`sopuli.invocation` writes for an exception that ends the run never
    covers it, and this writes one where the error is reported. An error
    converted and then raised goes through :func:`_as_error`, so ``--debug``
    does not write its traceback twice.
    """
    FINDINGS.debug("finding from %s", type(error).__name__, exc_info=error)
    return _as_error(error)


def _reach_warning(error: Exception) -> tuple[str, ...]:
    """The driver's sentence about why the server could not be reached, if it
    gave one (:attr:`~sopuli.driver.protocol.DriverError.reach_warning`)."""
    warning = getattr(error, "reach_warning", None)
    return (warning,) if warning else ()


def _password_limits() -> str:
    """Each product's password byte limit in words, from the registry, so the
    help names no driver itself."""
    return "; ".join(
        f"{kind}: {driver.password_limit}"
        for kind, driver in DRIVERS.items()
        if driver.password_limit
    )


@cli.group("policy")
def policy_group() -> None:
    """Inspect password policies."""


@policy_group.command("sample")
@click.argument("name", required=False)
@click.option(
    "--count",
    type=click.IntRange(1, 100),
    default=3,
    show_default=True,
    help="How many samples to draw.",
)
@click.option(
    "--max-bytes",
    type=click.IntRange(1, 4096),
    help=f"Preview a target's byte limit ({_password_limits()}).",
)
@click.option(
    "--encoding",
    default="utf-8",
    show_default=True,
    help="The character set the byte limit is counted in.",
)
@click.option(
    "--reveal",
    is_flag=True,
    default=False,
    help="Print the sampled passwords. Text output only; they are never stored.",
)
@global_options
def policy_sample(
    name: str | None,
    count: int,
    max_bytes: int | None,
    encoding: str,
    reveal: bool,
    run: Invocation,
) -> str:
    """Show what a password policy produces, without touching anything.

    A policy is a few numbers and a character set name, and they do not show
    what the passwords look like. This command draws samples so you can see:
    whether a `custom` character set gives what you meant, whether 24
    characters fit a 30-byte limit, or whether the passwords survive a `.env`
    file.

    The command opens no connection and writes nothing. Nothing it draws is
    stored, in a vault or anywhere else. `--max-bytes` and `--encoding` preview
    what a target would accept without connecting to one. Only a connection
    can read a target's real limit, and this command makes none.

    `--reveal` prints the passwords. The tool allows this because a sample is
    not a credential: nothing logs in with it and it is never stored. The tool
    refuses `--reveal` with `--output json` or `jsonl`, because JSON output is
    what gets captured and sent to log storage. The JSON output has no field
    for the passwords at all.

    NAME must be a policy the config declares; the tool refuses any other
    name. Without NAME the command uses `defaults.policy`.
    """
    document = run.document

    if reveal and run.is_json:
        # Silently dropping the flag is the defect `select_option` describes; the
        # refusal is `config show --select`'s precedent. Which way round matters:
        # `--output json` is the safe one, so it wins and the *revealing* flag is
        # what has to go.
        #
        # A UsageError, for `config show --select`'s reason as well: two flags
        # that cannot both be honoured is a fact about argv, not about the file.
        raise click.UsageError(
            "--reveal cannot be used with --output json or jsonl\n"
            "       json output is what gets captured and shipped to log "
            "aggregation, so a sample never\n"
            "       appears in it -- drop --reveal, or use the text output"
        )

    paths = run.sources
    config = run.config
    chosen, policy = _policy_to_sample(config, name)

    limit = None if max_bytes is None else ByteLimit(max_bytes=max_bytes, encoding=encoding)
    samples = [generate(policy, limit=limit) for _ in range(count)]
    described = describe_all(samples, policy, limit=limit)

    document.policy = build_policy_section(chosen, policy, described, limit=limit)
    document.finish(
        ExitCode.SUCCESS,
        Summary(total=count, ok=sum(1 for one in described if one.compliant), changed=0, failed=0),
    )
    return render_samples(paths, chosen, policy, samples, described, limit=limit, reveal=reveal)


def _policy_to_sample(config: Config, name: str | None) -> tuple[str, PasswordPolicy]:
    """The policy that was asked for, or the file's default.

    `defaults.policy` is read directly, as `bindings.py` already reads it: it is
    the chain the file itself describes (§3), and the `SOPULI_*` and command-line
    layers above it belong to the precedence resolver (decision #10) rather than
    here.

    **Both refusals below stay `ConfigError`, on exit 9, even though the name was
    typed on the command line.** This is the boundary J7 predicted would
    blur, and the test is not where the name came from but what is wrong: argv
    resolved to a valid command with valid options, the run began, and the
    configuration turned out not to declare what it asked for. `sopuli policy
    sample nosuch` is answerable only by reading the file, so it is the file the
    operator has to go and fix -- which is what exit 9 tells them. The two flag
    refusals above are the other case: nothing is wrong with any file.
    """
    chosen = name if name is not None else config.defaults.policy
    if chosen is None:
        raise ConfigError(
            "no policy to sample",
            hint=(
                "name one -- `sopuli policy sample NAME` -- or set `defaults.policy:` in the config"
            ),
        )
    dangling(
        chosen,
        {policy.name for policy in config.policies},
        noun="policy",
        section="policies",
        # A name typed on the command line has no place in the document to
        # point at; one that came from the file does, and naming it is what
        # sends the reader to the line to fix.
        at=ROOT.key("defaults").key("policy") if name is None else ROOT,
    )
    return chosen, next(policy for policy in config.policies if policy.name == chosen).password


@cli.group("account")
def account_group() -> None:
    """Act on an account a person owns, rather than one an application uses."""


@account_group.command("suspend")
@click.option(
    "--account",
    "account",
    required=True,
    metavar="NAME",
    help="The one account to suspend. Required: this verb acts on exactly one.",
)
@target_selector_options
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Required where `safety.confirm_environments` applies.",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help=(
        "Waive guardrails 2 to 5 and 7. Nothing waives guardrails 1, 6 and 8: an "
        "account the config does not declare, a superuser, and a role the server "
        "reserves. Guardrail 9, a global privilege, applies only on MariaDB, to every "
        "account, because a `role:` rule there admits the role's creator; elsewhere "
        "this verb sets no password, so it does not apply."
    ),
)
@global_options
def account_suspend(
    account: str,
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    groups: tuple[str, ...],
    confirm: bool,
    force: bool,
    run: Invocation,
) -> str:
    """Lock a person's account, for offboarding. A reset will not unlock it.

    The command locks an account that `personal_accounts:` declares. On Oracle
    it issues `ALTER USER ... ACCOUNT LOCK`, and the account ends up `LOCKED`.
    That is different from the `LOCKED(TIMED)` state that a failed-login limit
    causes: `LOCKED(TIMED)` ends by itself after `PASSWORD_LOCK_TIME`, and
    `LOCKED` lasts until someone unlocks the account. On PostgreSQL it issues
    `ALTER ROLE ... NOLOGIN`, which blocks every way of logging in. On MySQL it
    issues `ALTER USER ... ACCOUNT LOCK`; a block after failed logins does not
    count as a lock there, because the tool cannot see it. On MariaDB it issues
    `ALTER USER ... ACCOUNT LOCK` on every run and reports a change, because
    the lock cannot be read there.

    `--account` is required and takes one name, because an offboarding is one
    person leaving, and a mutating verb must name its account instead of
    choosing a set. The target selectors choose where the account is
    suspended, not which account.

    Where `personal_accounts:` declares accounts by profile or role instead of
    by name, the tool checks the rule on each target, and refuses the account
    on any target where the rule does not match it. A declaration can never
    turn one named account into several.

    The command uses the same account guardrails as every mutating verb, so
    suspending DBSNMP is refused just as rotating it would be. `--force`
    waives guardrails 2 to 5 and 7, never 1, 6 or 8. Guardrail 9 does not
    apply, because suspending sets no password, except on MariaDB: there a
    `role:` rule declares the account that created the role, and nothing else
    stops it locking root. So on MariaDB it refuses every account with a
    global privilege, one declared by name too.

    An account that is already locked reports no change, and the command
    issues nothing, except on MariaDB. The driver reads the state first,
    because Oracle and PostgreSQL both accept the statement silently for a
    locked account.

    The command changes no password and writes to no store, so it takes no
    advisory lock and cannot reveal a secret.
    """
    document = run.document
    action = "suspending an account"
    refuse_if_readonly(run.resolved, action=action)

    selection = selected(selectors, targets, (), groups, ())
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    # Every selected target is reached: the account is named on the command line,
    # and no application binds it (#1670).
    run = _with_estate_safety(run, config, every_target=True)
    refuse_if_readonly(
        run.resolved, action=action, estate=config, every_target=True, reads=_ACCOUNT_READS
    )

    reached = config.expanded_targets
    _refuse_a_bare_mysql_name(account, reached)
    plan = plan_builder.build_for_accounts(
        config, [(account, target.name) for target in reached], intent=["account_lock"]
    )
    refuse_if_over_limit(run.resolved, plan.blast_radius, action=action)
    refuse_if_nobody_to_ask(reached, run.prompt, action=action)
    _record_account_plan(plan, run)
    # Before the question, as in `account expire-password` (#1214): an
    # unattended run is refused with no login, and the plan-time logins come
    # before a person is asked.
    demand = _refuse_unconfirmable(
        plan, run, action=action, confirmed=confirm, noun="account", secret_column=False
    )
    _refuse_unresolvable_rules(reached, run, config, members=False)
    _ask_environments(plan, run, demand, action=action, noun="account", secret_column=False)

    if not reached:
        document.finish(ExitCode.SUCCESS, Summary())
        return _account_plan_text(plan) + "\n\nnothing to suspend"

    found = _suspend_estate(reached, account, run, config, force=force, preview=run.dry_run)

    document.results = [record.as_json() for record in found]
    unchecked = _account_caveats(found)
    document.diagnostics.extend(unchecked)
    states = [record.state for record in found]
    changed = sum(1 for record in found if record.changed)
    document.finish(_suspend_exit(states), summarise_suspend(states, changed=changed))

    header = _account_plan_text(plan)
    body = render_suspend(
        [
            (record.account, record.target, record.state, record.status, record.detail)
            for record in found
        ],
        changed=changed,
        preview=run.dry_run,
        would_suspend=sum(1 for one in found if one.would_suspend) if run.dry_run else None,
    )
    # Printed as well as serialised, for `creds apply`'s reason: a guardrail that
    # did not run, reported only in JSON, is reported to nobody at a terminal.
    return "\n".join([f"{header}\n\n{body}", *render_notices([one.message for one in unchecked])])


@dataclass(frozen=True)
class _Suspended:
    """One (account, target) after `account suspend` has looked at it."""

    account: str
    target: str
    state: str
    changed: bool
    detail: str | None = None
    #: ``ACCOUNT_STATUS`` as it was **read**, before anything was issued.
    status: str | None = None
    overridden: tuple[guardrails.Refusal, ...] = ()
    #: §4's checks that could not be run, on a row the guardrails let through.
    #: **Never serialised as a result field**: the caller turns them into
    #: `SOPULI-W018` in ``diagnostics[]``, once per (target, check).
    caveats: tuple[guardrails.Caveat, ...] = ()
    #: Under ``--dry-run``, whether this row cleared every gate and would have
    #: been suspended. Always ``False`` on a real run, where ``changed`` is the
    #: answer -- one field serving both would make "would have" and "did"
    #: indistinguishable in the one place it matters.
    would_suspend: bool = False
    duration_ms: int | None = None
    error: Error | None = None

    def as_json(self) -> dict[str, Any]:
        return build_suspend_result(
            self.account,
            self.target,
            state=self.state,
            changed=self.changed,
            detail=self.detail,
            status=self.status,
            overridden=self.overridden,
            duration_ms=self.duration_ms,
            error=self.error,
        )


def _suspend_exit(states: Sequence[str]) -> ExitCode:
    """Exit 4 where a target could not be reached, 0 otherwise.

    A refusal is not a failure: ``SKIPPED`` is the guardrails doing their job and
    ``ACCOUNT_MISSING`` is an ordinary fact about an estate where somebody has an
    account on four of nine targets. Neither is a reason for a scheduled caller to
    page anyone, and an exit code that said otherwise would make this verb
    unusable from a script.
    """
    failed = set(states) - {suspend.LOCKED, suspend.SKIPPED, suspend.ACCOUNT_MISSING}
    return ExitCode.PARTIAL if failed else ExitCode.SUCCESS


def _suspend_estate(
    targets: Sequence[ExpandedTarget],
    account: str,
    run: Invocation,
    config: Config,
    *,
    force: bool,
    preview: bool,
) -> list[_Suspended]:
    """The named account, target by target, one connection each."""
    return [
        _suspend_one(target, account, run, config, force=force, preview=preview)
        for target in targets
    ]


def _suspend_one(
    target: ExpandedTarget,
    account: str,
    run: Invocation,
    config: Config,
    *,
    force: bool,
    preview: bool,
) -> _Suspended:
    """One target: read the account, decide, and lock it or say why not.

    **The state is read before anything is decided**, because both gates need it:
    a predicate in ``personal_accounts:`` is resolved from the profile and the
    roles on it, and §4's guardrails run on the spelling the database gave back.

    Under ``--dry-run`` the read still happens and the statement does not. A
    preview that skipped the read would have nothing to preview -- which account
    is declared here, what state it is in, and which guardrail would stop it are
    the answers somebody runs one for.
    """
    started = time.monotonic()
    session = None
    try:
        try:
            session = _open_session(target, run, config)
            # As in `_reset_one`: asked again on every MySQL target.
            _refuse_mandatory_roles(session, config, target)
            state = session.describe_user(account)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            reported = _finding(error)
            return _Suspended(
                account=account,
                target=target.name,
                state=check_states.ERROR,
                changed=False,
                detail=reported.message,
                duration_ms=_elapsed(started),
                error=reported,
            )

        decision = suspend.decide(
            state,
            config=config,
            account=account,
            target=target.name,
            target_type=target.target.type,
            force=force,
        )
        status = state.status if state is not None else None
        overridden = decision.review.overridden if decision.review is not None else ()
        if not decision.proceed:
            _left_alone(account, target.name, decision.state, decision.detail)
            return _Suspended(
                account=account,
                target=target.name,
                state=decision.state,
                changed=False,
                detail=decision.detail,
                status=status,
                overridden=overridden,
                duration_ms=_elapsed(started),
            )
        caveats = _caveats_of(decision.review)

        if preview:
            return _Suspended(
                account=account,
                target=target.name,
                state=decision.state,
                changed=False,
                detail=f"{decision.detail}; would be suspended",
                status=status,
                overridden=overridden,
                caveats=caveats,
                would_suspend=True,
                duration_ms=_elapsed(started),
            )

        try:
            change = session.suspend_account(account)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            reported = _finding(error)
            return _Suspended(
                account=account,
                target=target.name,
                state=check_states.ERROR,
                changed=False,
                detail=reported.message,
                status=status,
                overridden=overridden,
                caveats=caveats,
                duration_ms=_elapsed(started),
                error=reported,
            )

        if not change.changed:
            _left_alone(account, target.name, suspend.LOCKED, change.detail or change.status)
        return _Suspended(
            account=account,
            target=target.name,
            state=suspend.LOCKED,
            changed=change.changed,
            detail=change.detail,
            status=change.status,
            overridden=overridden,
            caveats=caveats,
            duration_ms=_elapsed(started),
        )
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


@account_group.command("expire-password")
@click.option(
    "--account",
    "account",
    required=True,
    metavar="NAME",
    help="The one account to expire. Required: this verb acts on exactly one.",
)
@target_selector_options
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Required where `safety.confirm_environments` applies.",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help=(
        "Waive guardrails 2 to 5 and 7. Nothing waives guardrails 1, 6 and 8: an "
        "account the config does not declare, a superuser, and a role the server "
        "reserves. Guardrail 9, a global privilege, applies only on MariaDB, to every "
        "account, because a `role:` rule there admits the role's creator; elsewhere "
        "this verb sets no password, so it does not apply."
    ),
)
@global_options
def account_expire_password(
    account: str,
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    groups: tuple[str, ...],
    confirm: bool,
    force: bool,
    run: Invocation,
) -> str:
    """Make a person change their password at next logon, without setting one.

    The command issues `ALTER USER ... PASSWORD EXPIRE` for an account that
    `personal_accounts:` declares. It works on Oracle, MySQL and MariaDB targets.
    PostgreSQL cannot make a role change its password at its next login, and
    SQL Server takes MUST_CHANGE only with a new password, so a PostgreSQL or
    SQL Server target refuses the run with exit 5 before any account is
    touched. It draws, sends and shows no password, so there is nothing to
    deliver and nothing that could leak. That is why it is a separate verb, not
    a flag on `reset-password`.

    The command closes an open rollover window first, with `EXPIRE PASSWORD
    ROLLOVER PERIOD`, and then expires the password. Expiring alone does not
    close the window: the old password keeps working during the window, and
    can be used to set the next one. After this command, someone who knows
    only the old password needs a reset. On MySQL it sends `DISCARD OLD
    PASSWORD` first, because a password kept with `RETAIN CURRENT PASSWORD`
    still works after the expiry, and the tool cannot see whether one is kept.
    On MariaDB it sends `PASSWORD EXPIRE` alone: a second login method someone
    added with `OR` survives it, and both passwords then log in only to set a
    new one.

    `--account` names one account, and a profile or role rule in
    `personal_accounts:` never widens it, as for `account suspend`. The command
    uses the same account guardrails as every mutating verb. `--force` waives
    guardrails 2 to 5 and 7, never 1, 6 or 8. Guardrail 9 does not apply,
    because expiring sets no password, except on MariaDB: there a `role:` rule
    declares the account that created the role. So on MariaDB it refuses every
    account with a global privilege, one declared by name too.

    An account that is already expired, with no window open, reports no
    change, and the command issues nothing. `EXPIRED(GRACE)` does not count as
    expired, because the password still works until this command runs. On
    MySQL, already expired means `password_expired` is `Y`, and such an account
    is left alone, retained password and all. A password past its lifetime has
    `N`, so the command expires it. On MariaDB, already expired also means
    `password_expired` is `Y`. The command leaves a lock of either kind alone.

    It writes no reset record and takes no advisory lock, because it delivers
    nothing.
    """
    document = run.document
    action = "expiring a password"
    refuse_if_readonly(run.resolved, action=action)

    selection = selected(selectors, targets, (), groups, ())
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    # Every selected target is reached: the account is named on the command line,
    # and no application binds it (#1670).
    run = _with_estate_safety(run, config, every_target=True)
    refuse_if_readonly(
        run.resolved, action=action, estate=config, every_target=True, reads=_ACCOUNT_READS
    )

    reached = config.expanded_targets
    _refuse_a_bare_mysql_name(account, reached)
    plan = plan_builder.build_for_accounts(
        config, [(account, target.name) for target in reached], intent=[PASSWORD_EXPIRE]
    )
    refuse_if_over_limit(run.resolved, plan.blast_radius, action=action)
    refuse_if_nobody_to_ask(reached, run.prompt, action=action)
    _record_account_plan(plan, run)

    # Invariant 4: a target that cannot expire a password refuses the run, exit
    # 5, before the confirmation and before any account is touched (#1201).
    # Under `--dry-run` too, so a preview never says "would be expired" where
    # the run would refuse. It is `_require_seen_expiry`'s pattern: one short
    # login per target, closed before the prompt, so no session waits on a
    # person. A target whose scope cannot be read is left to the run, where the
    # driver refuses the same way. An unattended run that the confirmation
    # would refuse is refused first, with no login (#1214).
    demand = _refuse_unconfirmable(
        plan, run, action=action, confirmed=confirm, noun="account", secret_column=False
    )
    scopes: dict[str, Scope | None] = {}
    for expanded in reached:
        scope = _plan_scope(expanded, run, config, scopes)
        if scope is not None:
            expire.require_expiry(scope, target=expanded.name)
    _refuse_unresolvable_rules(reached, run, config, members=False)

    _ask_environments(plan, run, demand, action=action, noun="account", secret_column=False)

    if not reached:
        document.finish(ExitCode.SUCCESS, Summary())
        return _account_plan_text(plan) + "\n\nnothing to expire"

    found = [
        _expire_one(target, account, run, config, force=force, preview=run.dry_run)
        for target in reached
    ]

    document.results = [record.as_json() for record in found]
    unchecked = _account_caveats(found)
    document.diagnostics.extend(unchecked)
    states = [record.state for record in found]
    changed = sum(1 for record in found if record.changed)
    document.finish(_expire_exit(states), summarise_expire(states, changed=changed))

    header = _account_plan_text(plan)
    body = render_expire(
        [
            (record.account, record.target, record.state, record.status, record.detail)
            for record in found
        ],
        # Targets this run changed and left expired, which is what the closing
        # line's "expired" claims -- not `changed`, which also counts a row whose
        # window close committed and whose expiry then failed. That row changed
        # the account and expired nothing, and the summary's `changed` still
        # counts it.
        #
        # **Keyed on the state, not on an applied `password_expire`**, because an
        # account found at `EXPIRED & IN ROLLOVER` has only its window closed: no
        # expiry is issued, and it is still this run that left it expired and
        # nothing else, which is what the closing line says.
        changed=sum(1 for record in found if record.changed and record.state == expire.EXPIRED),
        preview=run.dry_run,
        would_expire=sum(1 for one in found if one.would_expire) if run.dry_run else None,
    )
    # `account suspend`'s rule: printed as well as serialised.
    return "\n".join([f"{header}\n\n{body}", *render_notices([one.message for one in unchecked])])


@dataclass(frozen=True)
class _Expired:
    """One (account, target) after `account expire-password` has looked at it."""

    account: str
    target: str
    state: str
    changed: bool
    detail: str | None = None
    #: ``ACCOUNT_STATUS`` as it was **read**, before anything was issued.
    status: str | None = None
    #: One ``(kind, applied, detail)`` per statement the driver considered. Empty
    #: for a row that never reached it.
    actions: tuple[tuple[str, bool, str | None], ...] = ()
    overridden: tuple[guardrails.Refusal, ...] = ()
    #: ``_Suspended.caveats``: never serialised, reported as `SOPULI-W018`.
    caveats: tuple[guardrails.Caveat, ...] = ()
    #: Under ``--dry-run``, whether this row cleared every gate. ``_Suspended``'s
    #: rule: one field for "would have" and "did" would blur the two.
    would_expire: bool = False
    duration_ms: int | None = None
    error: Error | None = None

    def as_json(self) -> dict[str, Any]:
        return build_expire_result(
            self.account,
            self.target,
            state=self.state,
            changed=self.changed,
            actions=self.actions,
            detail=self.detail,
            status=self.status,
            overridden=self.overridden,
            duration_ms=self.duration_ms,
            error=self.error,
        )


def _expire_exit(states: Sequence[str]) -> ExitCode:
    """Exit 4 where a target could not be reached, 0 otherwise -- `suspend`'s rule."""
    failed = set(states) - {expire.EXPIRED, expire.SKIPPED, expire.ACCOUNT_MISSING}
    return ExitCode.PARTIAL if failed else ExitCode.SUCCESS


def _expire_detail(changes: Sequence[AccountChange]) -> str | None:
    """The row's one-line detail: what was done, or why nothing was.

    The statements that were issued, in order; where none was, the expiry's own
    reason, because "the password is already expired" is the answer and "no
    rollover window is open" is only half of it.
    """
    done = [change.detail for change in changes if change.changed and change.detail]
    if done:
        return "; ".join(done)
    return next((change.detail for change in changes if change.action == PASSWORD_EXPIRE), None)


def _expire_one(
    target: ExpandedTarget,
    account: str,
    run: Invocation,
    config: Config,
    *,
    force: bool,
    preview: bool,
) -> _Expired:
    """One target: read the account, decide, and expire it or say why not.

    ``_suspend_one``'s shape: the state is read before anything is decided, and
    under ``--dry-run`` the read happens and the statements do not.
    """
    started = time.monotonic()
    session = None
    try:
        try:
            session = _open_session(target, run, config)
            # As in `_reset_one`: asked again on every MySQL target.
            _refuse_mandatory_roles(session, config, target)
            state = session.describe_user(account)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            reported = _finding(error)
            return _Expired(
                account=account,
                target=target.name,
                state=check_states.ERROR,
                changed=False,
                detail=reported.message,
                duration_ms=_elapsed(started),
                error=reported,
            )

        decision = expire.decide(
            state,
            config=config,
            account=account,
            target=target.name,
            target_type=target.target.type,
            force=force,
        )
        status = state.status if state is not None else None
        overridden = decision.review.overridden if decision.review is not None else ()
        if not decision.proceed:
            _left_alone(account, target.name, decision.state, decision.detail)
            return _Expired(
                account=account,
                target=target.name,
                state=decision.state,
                changed=False,
                detail=decision.detail,
                status=status,
                overridden=overridden,
                duration_ms=_elapsed(started),
            )
        caveats = _caveats_of(decision.review)

        if preview:
            return _Expired(
                account=account,
                target=target.name,
                state=decision.state,
                changed=False,
                detail=f"{decision.detail}; would be expired",
                status=status,
                overridden=overridden,
                caveats=caveats,
                would_expire=True,
                duration_ms=_elapsed(started),
            )

        try:
            changes = session.expire_password(account)
        except PartialAccountChangeError as error:
            # The window closed and the expiry failed. Still an error, and
            # still exit 4, but the row says what did happen: `changed` is true
            # and the close is reported as applied.
            reported = _finding(error)
            done = tuple((one.action, one.changed, one.detail) for one in error.completed)
            return _Expired(
                account=account,
                target=target.name,
                state=check_states.ERROR,
                changed=True,
                detail=f"{_expire_detail(error.completed)}; then: {reported.message}",
                status=status,
                actions=(*done, (PASSWORD_EXPIRE, False, reported.message)),
                overridden=overridden,
                caveats=caveats,
                duration_ms=_elapsed(started),
                error=reported,
            )
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            reported = _finding(error)
            return _Expired(
                account=account,
                target=target.name,
                state=check_states.ERROR,
                changed=False,
                detail=reported.message,
                status=status,
                overridden=overridden,
                caveats=caveats,
                duration_ms=_elapsed(started),
                error=reported,
            )

        if not any(change.changed for change in changes):
            said = _expire_detail(changes) or "nothing to change"
            _left_alone(account, target.name, expire.EXPIRED, said)
        return _Expired(
            account=account,
            target=target.name,
            state=expire.EXPIRED,
            changed=any(change.changed for change in changes),
            detail=_expire_detail(changes),
            status=changes[0].status if changes else status,
            actions=tuple((change.action, change.changed, change.detail) for change in changes),
            overridden=overridden,
            caveats=caveats,
            duration_ms=_elapsed(started),
        )
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


def _unseen_methods_built() -> str:
    """The implemented unseen delivery methods, as reset-password's help names them."""
    unseen = [f"`{m}`" for m in delivery_config.IMPLEMENTED if m != delivery_config.MANUAL]
    if len(unseen) == 1:
        return f"{unseen[0]} is the unseen method"
    return f"{', '.join(unseen)} are the unseen methods"


@account_group.command("reset-password")
@click.option(
    "--account",
    "account",
    required=True,
    metavar="NAME",
    help="The one account to reset. Required: this verb acts on exactly one.",
)
@target_selector_options
@click.option(
    "--keep-rollover",
    is_flag=True,
    default=False,
    help=(
        "Leave an open rollover window open, so the old password keeps working. "
        "Refused with `delivery.method: manual`."
    ),
)
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Refused with `delivery.method: manual`, which always asks.",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help=(
        "Waive guardrails 2 to 5 and 7. Nothing waives guardrails 1, 6, 8 and 9 (an "
        "account the config does not declare, a superuser, a role the server reserves, "
        "and an account with a global privilege), or an account locked on purpose."
    ),
)
@global_options
@help_with(
    unseen=_unseen_methods_built(),
    manual=delivery_config.MANUAL,
)
def account_reset_password(
    account: str,
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    groups: tuple[str, ...],
    keep_rollover: bool,
    confirm: bool,
    force: bool,
    run: Invocation,
) -> str:
    """Give a person's account a new password, and hand it over.

    This is for someone who cannot get into their own account, usually because
    the password expired and they no longer know it. The command draws a new
    password, sets it, and delivers it by the method `delivery:` names. It
    works on Oracle, MySQL, MariaDB and SQL Server targets, and on PostgreSQL
    by an unseen method only. On MariaDB a reset never unlocks the account,
    because the tool cannot tell a suspension from a block after failed
    logins: a DBA unlocks it by hand after checking for a suspension. On SQL
    Server the unseen path needs a `reset_records:` block where the login's
    CHECK_POLICY is on, because the reset turns the policy off and keeps the
    login's flags there until it sets them back.

    The configuration chooses one of two paths. The unseen path, the default,
    puts the password where only the owner can fetch it, and shows it to
    nobody. {unseen} this build implements. The tool refuses a method that is
    not built before it changes the password. The seen path,
    `delivery.method: {manual}`, prints the password on your terminal and
    always expires the account. The owner must change the password at first
    logon, which ends your knowledge of it.

    `--confirm` cannot be used with `{manual}`. That path asks every time, and
    no flag can answer for you: the question checks that a person is watching.
    If nobody can answer, nobody can receive the password either. For the same
    reason, the tool refuses the seen path unless stdin and stdout are both
    terminals, so a redirect or a pipe cannot stand in for the person.

    Running the command twice draws a second password, and the first one stops
    working. A random draw has no target state to converge on, so the command
    is not idempotent, and its output says so.

    The command closes the rollover window by default, so the old password
    stops working at once. `--keep-rollover` leaves the window open, for a
    reset where the person still knows the old password. Do not use it after a
    suspected disclosure, because someone else knows the old password too. The
    tool refuses `--keep-rollover` with `{manual}`, because there the closed
    window is what makes the expiry end your knowledge of the password. It
    refuses it on a MySQL or MariaDB target too: a reset there always ends the
    old password, because a kept one cannot be read back.

    `--account` names one account. The target selectors choose where it is
    reset, not which account; each target holds a separate account with a
    separate password. Where `personal_accounts:` declares accounts by a
    profile or role rule, the tool refuses the account on any target where the
    rule does not match it, as for `account suspend`.
    """
    document = run.document
    action = "resetting a password"
    refuse_if_readonly(run.resolved, action=action)

    # The three delivery gates run before a selector is judged and before
    # anything connects: a reset with nowhere to deliver, a seen reset asked to
    # keep the rollover window, or one whose seen path cannot be watched, must
    # not reach a database at all. UC-2 6.4's ordering is about
    # which failure to prefer once a run is under way; this is about not starting.
    delivery = reset.deliverable(run.config.delivery)
    reset.refuse_kept_window(delivery, keep_rollover=keep_rollover)
    reset.refuse_seen_path(
        delivery,
        is_json=run.is_json,
        stdout_is_terminal=is_a_terminal(sys.stdout),
        stdin_is_terminal=is_a_terminal(sys.stdin),
        confirm_given=confirm,
        preview=run.dry_run,
    )
    if delivery.is_seen and not run.dry_run:
        # Asked here rather than at the prompt, which comes after the password
        # is set: a refusal there would leave a changed password nobody saw.
        _refuse_if_profile_unattended(
            run,
            action="a seen reset",
            hint=(
                "`delivery.method: manual` always asks and --confirm cannot answer it -- "
                "run it under a profile that can be answered, or use an unseen delivery method"
            ),
        )

    selection = selected(selectors, targets, (), groups, ())
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    # Every selected target is reached: the account is named on the command line,
    # and no application binds it (#1670).
    run = _with_estate_safety(run, config, every_target=True)
    refuse_if_readonly(
        run.resolved, action=action, estate=config, every_target=True, reads=_ACCOUNT_READS
    )
    # After the estate merge, because a target's or a group's `safety:` block is
    # layer 4 and cannot narrow the set until a selector has run (decision #424).
    # `--force` is not passed and cannot be: this is a safety setting, and
    # invariant 10 is that no source relaxes one.
    refuse_disallowed_method(run.resolved, delivery.method)

    reached = config.expanded_targets
    _refuse_a_bare_mysql_name(account, reached)
    reset.refuse_unreadable_kept_window(reached, keep_rollover=keep_rollover)
    reset.refuse_unmasked_seen_password(delivery, config, account, reached)
    # Before the plan, the prompt and any event, `--dry-run` included: a preview
    # must not say "would be reset" for a run that will be refused. With them,
    # what the delivery backends would refuse from the config alone (#1257); the
    # backends themselves, and their store logins, come after any question.
    _refuse_personal_delivery_store(config, delivery, reached)
    binding_stores.refuse_non_production_admin_stores(config, reached, env=os.environ)
    onepassword_token = _refuse_undeliverable(run, config, delivery, reached)
    plan = plan_builder.build_for_accounts(
        config,
        [(account, target.name) for target in reached],
        intent=_reset_intent(),
    )
    refuse_if_over_limit(run.resolved, plan.blast_radius, action=action)
    refuse_if_nobody_to_ask(reached, run.prompt, action=action)
    _record_account_plan(plan, run)
    # No-ops outside `--output jsonl`. A seen reset reaches them only as
    # a `--dry-run`: the real one is refused under every machine format above,
    # and a preview is exempt from that refusal because it shows no password
    # (UC-2 §6.5). So `password.displayed` has no emitter by
    # construction -- the one run that could stream the seen path displays
    # nothing.
    emitter = run.emitter()
    emitter.event(document, "plan.resolved", data=document.plan)
    # The half of the confirmation that needs no connection: an unattended run
    # that nobody can answer is refused here, before any login (#1214).
    demand = _refuse_unconfirmable(
        plan, run, action=action, confirmed=confirm, noun="account", secret_column=False
    )

    # The record path is derived before anything connects, so a name it cannot
    # be built from is a plan-time refusal (invariant 4) rather than a failure
    # after the password has already changed.
    paths = _record_paths(config, account, reached)

    # **The notify channel too, and for the same invariant.** Not inside `_notify`,
    # which wraps everything in a bare `except` so that a dead webhook cannot fail
    # a reset that already succeeded. There it would swallow `SOPULI-20003` too,
    # and a configured channel whose client is not installed would become a
    # warning *after* the password changed, when it was knowable before the run
    # connected to anything. Invariant 4 and E5's contract say
    # configured-but-uninstalled fails use with exit 9.
    #
    # **Not skipped under `--dry-run`**, unlike `_delivery_backends` below. That
    # one is skipped because opening a store needs credentials a preview should
    # not demand; resolving a channel imports a module and opens nothing, and
    # telling an operator their notify client is missing is among the things a
    # preview is *for*.
    channel = _notify_channel(delivery)

    # Before any password is drawn (#857), and after the refusals above, which
    # need no connection. Under `--dry-run` too: a preview that said "would be
    # reset" over a connection the run would refuse would be wrong.
    scopes: dict[str, Scope | None] = {}
    _require_encryption(reached, run, config, scopes=scopes)
    _require_seen_expiry(reached, run, config, delivery=delivery, scopes=scopes)
    _require_password_value(reached, run, config, scopes=scopes)
    _refuse_unresolvable_rules(reached, run, config, members=False)
    _refuse_unrecorded_flags(reached, run, config, delivery=delivery, account=account)

    # The question comes after the checks above, as in `account expire-password`
    # (#1214): a yes followed by a refusal means nothing, and teaches people to
    # answer without reading. The cost is that the checks' logins to each target,
    # and the password prompt of a target with `auth: prompt`, come before it.
    #
    # #1317: on MariaDB the reset ends a second login method the tool cannot
    # see. A warning in text goes out with the plan, so the operator reads it
    # before the question and before the change, `--dry-run` included.
    for target in reached:
        if target.target.type == MARIADB:
            run.document.warn_in_text(second_method_unseen(target.name))
    _ask_environments(plan, run, demand, action=action, noun="account", secret_column=False)

    # **The delivery backend**, after the question, so that an operator who
    # answers no has not logged in to the store. What it would refuse from the
    # config alone was refused before the logins (`_refuse_undeliverable`). A
    # refusal from the store's login or its preflight can still follow a yes:
    # that is the cost of keeping a no free of store logins (#1257).
    #
    # **Skipped under `--dry-run`**, which is UC-2 §6.5's preview exemption read
    # for a capability rather than for a guard: a preview delivers nothing, so it
    # needs nothing to deliver with, and opening the store would make `--dry-run`
    # require vault credentials that the run it previews would use and the
    # preview would not.
    #
    # On `vault_path` this is also where the store's policy is first checked, on
    # the account name as typed: a token that could read the person's path is
    # refused before any password is drawn (UC-2 §6.6).
    backends = _delivery_backends(
        run, config, delivery, reached, account=account, onepassword_token=onepassword_token
    )

    header = _account_plan_text(plan)
    if not reached:
        document.finish(ExitCode.SUCCESS, Summary())
        return header + "\n\nnothing to reset"

    # UC-2 3.4's first absence, after the empty-selection exit and before the
    # first connection: an operator who did not mean to run without a journal
    # can still stop, and a run that resets nothing has no record to be missing.
    notices: list[Diagnostic] = []
    if config.reset_records is None:
        unrecorded = no_reset_record()
        document.diagnostics.append(unrecorded)
        notices.append(unrecorded)

    if not run.dry_run:
        # **The plan goes out before the first statement** (invariant 8). The
        # verb returns its whole output as a string, so without this nothing
        # reaches the operator until the run is over. On stderr, which is where
        # `_confirm_environments` puts the same thing for the same reason: stdout
        # carries the result.
        #
        # **On the seen path the argument is the prompt**: without this the
        # operator would be asked to expose a password before seeing what the run
        # was about to do, and by then the DDL has already run.
        #
        # **On an unseen path there is no prompt, and the argument is failure.**
        # The plan is still the first thing in the returned output, and a path
        # with no consent step has no decision to protect. But a multi-target run
        # that raises on target three never builds the returned string, so the
        # operator gets a traceback-shaped failure with no record of what the run
        # had been about to touch. That is the case the `click.Abort` handling
        # exists for, reached by a different route, and echoing here is the same
        # fix.
        _show_plan(plan, run, noun="account", secret_column=False)

    # UC-2 §3.3's lock, keyed on the record's path -- the one location that
    # exists on the seen path and the unseen one alike, and the unit two
    # concurrent resets collide on. None under `--dry-run` (a preview takes no
    # lock, as `creds generate` does not) and none where no `reset_records:`
    # block declares a store, which is what `SOPULI-W024` above has already
    # said: where there is no store there is no lock.
    manager = _reset_lock_manager(run, config, selection)
    found: list[_Reset] = []
    stolen: LockStolenError | None = None
    declined = False
    try:
        keys = _reset_lock_keys(config, account, reached)
        with manager.holding(keys) if manager is not None else nullcontext():
            for target in reached:
                key = _reset_lock_key(config, account, target)
                if manager is not None and key is not None:
                    try:
                        # The fence, immediately before the statements rather
                        # than once for the run (UC-1 §8): what a stalled run
                        # holds is a memory of having held a lock.
                        manager.check(key)
                    except LockStolenError as lost:
                        stolen = lost
                        break
                emitter.event(document, "target.started", target=target.name)
                try:
                    one = _reset_one(
                        target,
                        account,
                        run,
                        config,
                        delivery=delivery,
                        force=force,
                        keep_rollover=keep_rollover,
                        preview=run.dry_run,
                        record_at=paths.get(target.name),
                        backend=backends.get(target.name),
                        channel=channel,
                    )
                except _Declined as stop:
                    # The seen path's prompt, declined. The password was set
                    # before the prompt, so the run reports what it did like a
                    # finished one and only then aborts (#738).
                    one, declined = stop.row, True
                found.append(one)
                _reset_events(one, run)
                if declined:
                    break
    except LockDeniedError as denied:
        # Exit 7, and nothing was issued: acquisition is all-or-nothing and
        # happens before the first connection, so a reset refused here is a
        # reset that did not start. Somebody else is resetting this account on
        # this target, which is the collision §3.3 keys the lock to prevent.
        if manager is not None:
            _record_locks(document, manager, denied=denied)
        emitter.event(document, "lock.denied", data=denied_entry(denied))
        raise
    except click.Abort:
        # Anything else that stops the run. `holding()` has already let the lock
        # go in its `finally`, so this records a lock that is released rather
        # than one that looks stuck -- and it records it at all because a run
        # abandoned half way is exactly when somebody needs to know what it held.
        if manager is not None:
            _record_locks(document, manager)
        raise

    if manager is not None:
        _record_locks(document, manager)

    document.results = [one.as_json() for one in found]
    states = [one.state for one in found]
    changed = sum(1 for one in found if one.changed)
    if stolen is not None:
        # `creds generate`'s split, for its reason: exit 7 asserts that nothing
        # happened, which is a lie once one target's password has been reset.
        # Printed as well as serialised, because on this verb the reader is by
        # definition at a terminal (§6.5) and the accounts *not* reached are the
        # thing they have to act on.
        fence = Diagnostic(level="error", message=stolen.message, code=LOCK_LOST)
        document.diagnostics.append(fence)
        notices.append(fence)
    # The unread check before the encryption warnings, `creds apply`'s order.
    later = [*_account_caveats(found), *_reset_notices(found)]
    document.diagnostics.extend(later)
    notices.extend(later)
    document.finish(
        _reset_exit(states, stolen=stolen is not None, changed=changed),
        summarise_reset(states, changed=changed),
    )

    body = render_reset(
        [(one.account, one.target, one.state, one.status, one.detail) for one in found],
        # Targets whose password was set, which is what the closing line's "reset"
        # claims -- not `changed`, which also counts a row whose unlock committed
        # and whose set then failed. That row changed the account and reset
        # nothing, and the summary's `changed` still counts it.
        changed=sum(
            1
            for one in found
            if any(kind == PASSWORD_SET and applied for kind, applied, _ in one.actions)
        ),
        preview=run.dry_run,
        would_reset=sum(1 for one in found if one.would_reset) if run.dry_run else None,
    )
    shown = "\n\n".join(one.shown for one in found if one.shown is not None)
    if shown and run.is_json:
        # **The hand-over goes to stderr when stdout is carrying the document.**
        # It is never *in* the document -- the schema has no property a
        # token could occupy -- and it still has to reach the operator, because
        # 6.1 bars it from the notify channel and nothing else carries it. The
        # split is the one this verb already makes for the plan and the prompt:
        # stdout carries the result, and in this mode the result is JSON.
        #
        # Unreachable for `manual`, which is refused with `--output json` before a
        # password is drawn. Only an unseen method reaches this line.
        _echo_err(shown, run=run)
        shown = ""
    # Printed as well as serialised: a warning nobody can see in the
    # default output is not surfaced, and these say the run kept no record of
    # itself -- which is what a terminal operator needs, and what
    # `diagnostics[]` alone tells only a JSON consumer.
    told = "\n".join(render_notices([one.message for one in notices]))
    if declined:
        # **The table and the notes, then the abort (#738).** The passwords set
        # before the prompt make every row and every note true, and the seen
        # path refuses JSON (§6.5 guard 2), so no document carries them: this
        # print is the only way the operator learns them. The boundary then
        # exits 8.
        # Through the emitter, which strips the table's colour when colour is
        # off. With the config's warnings and the hints, which `emit` adds on
        # every other path: a target that failed before the prompt was declined
        # still says what to do.
        text = "\n\n".join(part for part in (header, body, told, shown) if part)
        # Marked first: a write that fails part way must not have the abort
        # handler print the warnings a second time.
        document.warnings_shown = True
        emitter.emit_text(with_findings(document, text))
        raise click.Abort
    return "\n\n".join(part for part in (header, body, told, shown) if part)


def _reset_notices(found: Sequence[_Reset]) -> list[Diagnostic]:
    """The notes the rows carry, once the targets are done or a prompt was declined.

    The second of §3.4's absences is raised here rather than inside `_reset_one`,
    so that the plan-time one and this one are appended in the order they
    happened. A row carries a reason only when a record was attempted and failed;
    a row that wrote one, or never had a journal to write to, carries none.

    The notification's warning follows the record's, so the two read in the
    order they happened: the notification goes out first, and the journal is
    written last because it holds what happened (§6.4). The encryption warnings
    come once per target, for the targets a password was sent to (#697).

    A 1Password item left behind (#446) comes first: it happened during the
    delivery, before the notification and the record.
    """
    notes: list[Diagnostic] = []
    for one in found:
        if one.left_behind is not None:
            notes.append(handover_left_behind(one.account, one.target, one.left_behind))
        if one.record_error is not None:
            notes.append(reset_record_unwritten(one.record_error.path, one.record_error.reason))
        if one.notify_error is not None:
            notes.append(notification_unsent(one.account, one.target, one.notify_error))
    notes.extend(
        encryption_diagnostics(
            [(one.target, one.encryption) for one in found if one.encryption is not None]
        )
    )
    return notes


def _reset_events(one: _Reset, run: Invocation) -> None:
    """One target's reset on the stream, as soon as it is done.

    **Per target, as `creds check` streams, and not at the end as `apply` does.**
    A reset row is final when its target is: nothing decided afterwards is
    written back onto it, as a promotion is onto an apply row. So a stream that
    stops on target three has already said what happened on targets one and two.

    Everything is read off the row's own serialisation, so the events cannot
    disagree with ``results[]``. ``password.applied`` where the password was
    set, with no vault version -- a reset draws its password and stores it
    nowhere a version could name. ``password.delivered`` where the row says it
    was handed over, carrying the method and, on an unseen path, ``handover``:
    the accessor that names the hand-over and cannot perform it. The
    wrapping token itself goes to stderr under every machine format and never
    reaches this stream; the event schema closes the payload so nothing else can.
    """
    emitter = run.emitter()
    row = one.as_json()
    if any(kind == PASSWORD_SET and applied for kind, applied, _ in one.actions):
        emitter.event(
            run.document,
            "password.applied",
            account=one.account,
            target=one.target,
            data={"version": None, "outcome": one.state},
        )
    if row.get("delivered") is not None:
        delivered: dict[str, Any] = {"method": row["delivered"]}
        if "handover" in row:
            delivered["handover"] = row["handover"]
        emitter.event(
            run.document,
            "password.delivered",
            account=one.account,
            target=one.target,
            data=delivered,
        )
    emitter.event(run.document, "target.finished", account=one.account, target=one.target, data=row)


def _reset_lock_manager(
    run: Invocation,
    config: Config,
    selection: Selection,
    *,
    command: str = "account reset-password",
) -> LockManager | None:
    """The manager UC-2 §3.3's lock is taken with, or ``None`` for no lock.

    ``None`` in exactly two states, and neither is a failure: under
    ``--dry-run``, because a preview takes no lock any more than `creds
    generate`'s does, and where no `reset_records:` block declares a store,
    because **where there is no store there is no lock** -- the second half of
    the sentence `SOPULI-W024` already says out loud.

    **A store that is declared and cannot be reached is not one of the two.**
    Opening it here means such a run fails before it connects to a database and
    before anything is issued, which is where UC-1's lock stores already fail
    and the only honest answer: the estate asked for a lock, the lock cannot be
    taken, and nothing has happened yet. It is a different case from §3.4's
    absences, which are all about a store that went away *after* the password
    changed -- there the reset stands and a warning carries it.

    The store is opened through the run's own client cache, so the journal write
    that follows authenticates once rather than twice.
    """
    records = config.reset_records
    if run.dry_run or records is None:
        return None
    journal = _reset_journal(run, config)
    if journal is None:  # pragma: no cover -- `records` is not None, so neither is this
        return None
    return LockManager(
        stores={records.vault: _lockable(records.vault, config, {records.vault: journal})},
        correlation_id=run.document.correlation_id,
        command=command,
        selection=describe_selection(selection),
        break_expired=_break_expired(run),
        observer=_lock_events(run),
    )


def _reset_lock_key(config: Config, account: str, target: ExpandedTarget) -> LockKey | None:
    """One (target, account)'s lock, which is its record's path.

    Never raises here although :func:`~sopuli.reset_record.record_lock_key`
    can: the same derivation ran at plan time in :func:`_record_paths`, and a
    name it refuses has already ended the run.
    """
    records = config.reset_records
    if records is None:
        return None
    return reset_record.record_lock_key(
        records, target=target.name, account=account, product=target.target.type
    )


def _refuse_a_bare_mysql_name(account: str, reached: Sequence[ExpandedTarget]) -> None:
    """Refuse an `--account` that is not ``user@host`` where a target is MySQL or
    MariaDB.

    The config refuses such a name when the file declares it (#1202, decision
    4), but a ``profile:`` or ``role:`` rule admits a name typed on the command
    line, which the file never held. MySQL keeps one account per host, so a
    bare name names none of them. Refused at plan time (invariant 4), before
    anything connects, with :class:`ConfigError` and exit 9, as
    :func:`_record_paths` refuses a name it cannot use (#1225).

    **The whole run is refused, also where other targets are not MySQL.** One
    person's account is ``jdoe`` on Oracle and ``jdoe@%`` on MySQL, so one
    ``--account`` cannot name both, and a run that went ahead on the others
    would report the MySQL target as a failure the operator could only fix by
    running again. The hint says how to narrow the run instead. A ``user@host``
    name on an Oracle or PostgreSQL target is not refused: there it reports
    ``ACCOUNT_MISSING``, an ordinary outcome, and PostgreSQL allows ``@`` in a
    role name.

    A part quoted as SQL quotes it, or padded, is refused too, by the config's
    own rule (:func:`~sopuli.config.products.quoted_or_padded`).
    """
    hosted = [target for target in reached if target.target.type in USER_AT_HOST_TYPES]
    split = mysql_account(account)
    if not hosted or (split is not None and not quoted_or_padded(split)):
        return
    product = product_name(hosted[0].target.type)
    # Every product reached whose accounts are user@host, in a stable order.
    names = [
        product_name(kind)
        for kind in USER_AT_HOST_TYPES
        if any(target.target.type == kind for target in hosted)
    ]
    products = " and ".join(names)
    user = typed_user(account, default="jdoe")
    hint = (
        f"name the host after the last `@`, without quotes, as `{user}@%` or `{user}@10.%`: "
        f"{products} {'keeps' if len(names) == 1 else 'keep'} one account per host, "
        "each with its own password"
    )
    if len(hosted) < len(reached):
        hint += (
            f". For the other targets, leave the {products} ones out with `--target`, "
            "`--group` or `--select`, and run once for each spelling"
        )
    raise ConfigError(
        f"account {account!r} is not user@host without quotes, and target "
        f"{hosted[0].name!r} is {product}",
        hint=hint,
    )


#: The products where a role can be held by every account: MySQL's
#: `mandatory_roles`, MariaDB's `PUBLIC`, and SQL Server's `public`. On SQL
#: Server the same question also refuses a `role:` the tool login cannot read
#: without `VIEW ANY DEFINITION`, as `role_lookup` missing (#1554, Q6).
EVERY_ACCOUNT_ROLE_TYPES = frozenset({MYSQL, MARIADB, MSSQL})


def _refuse_mandatory_roles(session: Any, config: Config, target: ExpandedTarget) -> None:
    """Refuse a `role:` rule that names a role every account holds, exit 9: on
    MySQL a mandatory role, or a role one holds, with ``MandatoryRoleError``
    (#1225, decision 5); on MariaDB a role ``PUBLIC`` reaches, with
    ``PublicRoleError`` (#1272); on SQL Server ``public``, with
    ``PublicServerRoleError``, and a role the tool login cannot read, as
    ``role_lookup`` missing (#1554, Q6).

    Every account holds such a role, so the rule would admit every account on
    the server, and a rule that admits every account is not a whitelist
    (invariant 5). `account list` refuses it when it resolves the rule. A verb
    admits by the roles the account holds. On MySQL those leave mandatory roles
    out; on MariaDB they include such a role where it is also granted to the
    account directly. Either way the verb asks the listing's question here,
    before it describes the account, so that the verb and the listing refuse
    alike. Each `role:` rule that reaches the target is resolved: a few reads
    per rule.

    At plan time the refusal ends the run, exit 9. In the run it is that
    target's `ERROR` row, exit 4, as every refusal there is: an earlier target
    may already have been reset, and its row must still be reported.
    """
    if target.target.type not in EVERY_ACCOUNT_ROLE_TYPES:
        return
    for rule in rules_for(config, target.name):
        if rule.role is not None:
            session.resolve_role(rule.role)


#: Why an unseen reset of a login whose CHECK_POLICY is on is refused without
#: a `reset_records:` block (#1554, Q7): the plan-time refusal's words, and
#: the run's guard's, so the two cannot drift apart.
_UNKEPT_POLICY = (
    'target "{target}": an unseen reset of a login whose CHECK_POLICY is on needs a '
    "`reset_records:` block"
)
_UNKEPT_HINT = (
    "the reset turns the login's policy off and keeps its CHECK_POLICY and "
    "CHECK_EXPIRATION in the reset record until it sets them back, so a run that "
    "stopped would leave them off for good. Declare `reset_records:` "
    "(02-mssql-privileges.md §6.3), or use the seen reset, `delivery.method: manual`"
)


def _refuse_unrecorded_flags(
    targets: Iterable[ExpandedTarget],
    run: Invocation,
    config: Config,
    *,
    delivery: Delivery,
    account: str,
) -> None:
    """Refuse an unseen reset, at plan time, where a login's policy flags
    would have nowhere to be kept (#1554, Q7).

    SQL Server's unseen reset turns the login's policy off and keeps its
    ``CHECK_POLICY`` and ``CHECK_EXPIRATION`` in the reset record until it
    sets them back (``02-mssql-privileges.md`` §6.3). Without a
    `reset_records:` block there is no record, whatever the delivery, so a
    run that stopped after the change would leave the policy off for good.
    Where the login's ``CHECK_POLICY`` is on, the reset is refused, exit 9,
    naming the block. Where it is off, there is nothing to set back.

    One more connection per target the registry's
    ``reset_keeps_policy_flags`` names, and only on the unseen path with no
    block. A target that cannot be opened, or a login it cannot read, is
    left to the run, which reports it and refuses again before anything is
    sent.
    """
    if delivery.is_seen or config.reset_records is not None:
        return
    for expanded in targets:
        if not DRIVERS[expanded.target.type].reset_keeps_policy_flags:
            continue
        try:
            session = _open_session(expanded, run, config)
        except click.Abort:
            raise
        except Exception:  # noqa: BLE001 -- the run reports it on its row
            continue
        try:
            keeper = _flag_keeper(session)
            # Only where a rule declares the login on this target: an
            # undeclared one is refused by the run, on its own row, and its
            # flags are nothing this check needs (invariant 5).
            state = session.describe_user(account)
            declared = state is not None and (
                declared_on(
                    config, state.name, expanded.name, profile=state.profile, roles=state.roles
                )
                is not None
            )
            flags = keeper.reset_policy_flags(account) if keeper and declared else None
        except click.Abort:
            raise
        except Exception:  # noqa: BLE001 -- the run asks again, and reports it
            continue
        finally:
            with suppress(Exception):
                session.close()
        if flags is not None and flags.check_policy:
            raise ConfigError(_UNKEPT_POLICY.format(target=expanded.name), hint=_UNKEPT_HINT)


def _reset_lock_keys(
    config: Config, account: str, reached: Sequence[ExpandedTarget]
) -> list[LockKey]:
    """Every lock this run needs, in acquisition order.

    Sorted for :func:`~sopuli.lock.keys.acquisition_order`'s reason rather than
    for presentation: taking locks in one order across every run is what makes
    deadlock structurally impossible. A reset of one person on nine PDBs takes
    nine locks, and two operators doing it at once must not each hold half.
    """
    found = {
        key
        for key in (_reset_lock_key(config, account, target) for target in reached)
        if key is not None
    }
    return list(acquisition_order(found))


def _record_paths(
    config: Config, account: str, reached: Sequence[ExpandedTarget]
) -> dict[str, str]:
    """Where each target's record will go, derived before anything connects.

    Empty where no `reset_records:` block is declared, which is the documented
    mode rather than a failure (UC-2 §3.4) -- so a caller reads "no path for this
    target" as "nothing to write" and needs no second flag to tell the two apart.

    **A name the path cannot be built from is refused here** (invariant 4).
    :func:`~sopuli.reset_record.record_path` raises :class:`ValueError` for a
    target or an account that is not one path segment -- a `/` in either derives
    the same record path as a *different* pair, which is one journal describing
    two accounts and one lock where there should be two.
    Deriving at plan time is what keeps that a refusal rather than a discovery
    made after the password has changed.

    A :class:`ConfigError` and exit 9, because the offending name is in the
    file: `targets[].name` or the account the operator typed, and neither is a
    capability the database lacks.
    """
    records = config.reset_records
    if records is None:
        return {}
    derived: dict[str, str] = {}
    for target in reached:
        try:
            derived[target.name] = reset_record.record_path(
                records, target=target.name, account=account, product=target.target.type
            )
        except ValueError as error:
            raise ConfigError(
                f"no reset record path for {account} on {target.name}: {error}",
                hint=(
                    "the record is one per (target, account) under "
                    f"`reset_records.prefix` ({records.prefix}), so each name has to be "
                    "a single path segment"
                ),
            ) from error
    return derived


@dataclass(frozen=True)
class _RecordFailure:
    """A record that could not be written, and where it was going to go."""

    path: str
    reason: str


@runtime_checkable
class _FlagKeeper(Protocol):
    """A session whose unseen reset turns its login's policy off: SQL
    Server's (``02-mssql-privileges.md`` §6.3)."""

    keeps_policy_flags: bool

    def reset_policy_flags(self, account: str) -> PolicyFlags: ...

    def restore_policy(self, account: str, flags: PolicyFlags) -> bool: ...


@dataclass(frozen=True)
class _KeptFlags:
    """A SQL Server login's policy flags, kept across an unseen reset (§6.3).

    ``recorded`` is whether the reset record already held them: a reset that
    stopped after turning the policy off left them there, and they are the
    ones to set back, not what the login reads now. ``stored`` is the record
    as read, which the flags are added to before the change, and ``journal``
    the store it was read from, which the flags are written to.
    """

    flags: PolicyFlags
    recorded: bool
    stored: Any = None
    journal: SecretStore | None = None

    @property
    def need_restoring(self) -> bool:
        """:attr:`PolicyFlags.need_restoring`."""
        return self.flags.need_restoring


def _flag_keeper(session: Any) -> _FlagKeeper | None:
    """``session`` where it keeps its login's policy flags, else ``None``.

    A session that says it keeps them (`creds apply` asks the same
    attribute) and lacks the reset's methods is a fault, not a session
    without flags: running the unseen reset on it would turn a policy off with
    nothing recorded."""
    if not getattr(session, "keeps_policy_flags", False):
        return None
    if not isinstance(session, _FlagKeeper):
        raise InternalFaultError(
            "this session keeps its login's policy flags and cannot read or set them back "
            "for a reset",
            hint="this is a fault in sopuli: the driver is missing reset_policy_flags",
        )
    return session


def _flags_for_reset(
    keeper: _FlagKeeper,
    account: str,
    *,
    run: Invocation,
    config: Config,
    target: str,
    record_at: str | None,
) -> _KeptFlags:
    """Step 1 of an unseen reset on a session that keeps its login's policy
    flags (``02-mssql-privileges.md`` §6.3; #1554, decision 1). Reads only.

    The session refuses a login whose ``MUST_CHANGE`` is pending, naming the
    seen reset (decision 2). Flags a stopped reset recorded are kept, and the
    login is not read for them again: a second read would record the policy
    that stopped run left off. A run that stopped after its change always
    leaves ``CHECK_POLICY`` off, so recorded flags are kept only where the
    login's policy reads off: where it reads on, the record is from a run that
    stopped before its change, and what the login reads now is the truth.
    With no `reset_records:` block nothing can hold them, so a login whose
    ``CHECK_POLICY`` is on is refused (Q7).
    """
    now = keeper.reset_policy_flags(account)
    if record_at is None:
        if now.check_policy:
            raise DriverError(_UNKEPT_POLICY.format(target=target), hint=_UNKEPT_HINT)
        return _KeptFlags(now, recorded=False)
    journal = _reset_journal(run, config)
    if journal is None:
        raise InternalFaultError(
            f'target "{target}" needs the reset record to keep the login\'s policy flags '
            "while its policy is off, and this run has none",
            hint="this is a fault in sopuli: the run gave the reset no record to write to",
        )
    stored = journal.read(record_at)
    data = stored.data if stored is not None else None
    earlier = reset_record.recorded_flags(data, target=target, path=record_at)
    if earlier is not None and not now.check_policy:
        return _KeptFlags(earlier, recorded=True, stored=data, journal=journal)
    return _KeptFlags(now, recorded=False, stored=data, journal=journal)


def _record_flags_before(
    kept: _KeptFlags,
    *,
    path: str | None,
    account: str,
    target: str,
    secret: Secret,
    token: Secret | None,
) -> bool:
    """Write the flags into the reset record just before the change turns the
    policy off (§6.3), and say whether this call wrote them. Raises where
    they cannot be written, so the change is not sent. Nothing to write where
    the record already holds them, or where both flags are off.

    Invariant 2 is held against the document, as the record's own write holds
    it, and its ``AssertionError`` is a fault the caller lets through."""
    if kept.recorded or not kept.need_restoring or path is None or kept.journal is None:
        return False
    document = reset_record.with_flags(kept.stored, kept.flags, account=account, target=target)
    reset_record.assert_no_secret(document, secret=secret, token=token)
    # Unguarded, as the record's own write is: the advisory lock serialises
    # two resets of one account (UC-2 §3.3).
    kept.journal.write(path, document, cas=None)
    return True


def _unrecord_flags(
    kept: _KeptFlags,
    error: Exception,
    *,
    path: str | None,
    account: str,
    target: str,
) -> str | None:
    """After a change that failed, the flags this run wrote are taken out of
    the record where the change did not happen, so a later reset does not set
    back flags a DBA may have changed since. Returns what the row should add.

    The value's statement is atomic: one the server refused, or one never
    sent, changed nothing. One whose connection was lost after it went out
    (``connectivity``) may have committed with the policy off, so the record
    keeps the flags for the next reset, and the row says so.
    """
    if _carried(error) and getattr(error, "category", None) == "connectivity":
        return (
            "the value may have been set with the login's policy off; the reset record "
            "keeps its CHECK_POLICY and CHECK_EXPIRATION, and the next reset of this "
            "login sets them back"
        )
    journal = kept.journal
    if path is None or journal is None:
        return None
    before = (
        kept.stored if isinstance(kept.stored, Mapping) else {"account": account, "target": target}
    )
    try:
        journal.write(path, before, cas=None)
    except Exception as failure:  # noqa: BLE001 -- the reset has already failed
        return (
            "the reset record still holds the login's CHECK_POLICY and CHECK_EXPIRATION "
            f"from before this run, which nothing changed: {_finding(failure).message}"
        )
    return None


def _write_reset_record(
    run: Invocation,
    config: Config,
    *,
    path: str,
    account: str,
    target: str,
    delivery: Delivery,
    to: str | None,
    expired: bool,
    secret: Secret,
    token: Secret | None = None,
    audited: AuditCoverage | None = None,
    policy_flags: PolicyFlags | None = None,
) -> _RecordFailure | None:
    """Journal one reset, or say why it could not be (UC-2 §3.1).

    ``policy_flags`` is a SQL Server login's flags that this reset could not
    set back (§6.3): the record keeps them, so the next reset sets them back.
    ``None`` drops any it held, because they are back.

    **Called after the database has confirmed and after delivery** (§6.4). The
    record holds what happened, so writing it earlier would make it hold an
    intention -- which is also why §3.4 makes a failed write a warning on a
    *successful* run rather than a rollback: the password has already changed
    and the person still needs it.

    **On the seen path "after delivery" is as late as a function can be.**
    `_reset_one` prints the password on its own target, right after this write
    returns (#741), so the write happens once the value is composed and every
    guard has passed, a moment before it reaches the screen. Printing first
    would put a store write after the one emission in this tool that must never
    be retried.

    **`seen` records the path rather than the operator's eyes.** It is `true` for
    a `manual` delivery even where the prompt was declined and nothing was
    printed: the field answers "was this the path that shows a DBA a working
    password", which is what makes the absent `delivery.to` unambiguous (§3.1),
    and a journal that understated an exposure would be wrong in the direction
    that matters. What the operator did about the prompt is in the run document.

    Never raises. Every failure is a :class:`_RecordFailure` the caller turns
    into `SOPULI-W025`, because there is no failure here worth ending a run that
    has already succeeded.
    """
    try:
        # **Opening is inside the guard, not beside it.** `_stores_for` resolves
        # a credential and builds a client, and every one of those steps can
        # fail -- an unreachable Vault, a token that has expired since the run
        # began, a backend whose extra is not installed. Outside the guard that
        # exception would escape a reset that had already succeeded and turn it
        # into a failed run, which is exactly the false negative 3.4 rules out:
        # the password has changed and the person still needs it.
        journal = _reset_journal(run, config)
    except Exception as error:  # noqa: BLE001 -- never worth failing a done reset
        return _RecordFailure(path=path, reason=_finding(error).message)
    if journal is None:
        # Unreachable while `path` comes from `_record_paths`, which derives
        # nothing without a block -- and cheaper to answer than to prove at every
        # call site. A store that could not be opened is a failure, not a silence.
        return _RecordFailure(path=path, reason="no store to write it to")
    record = reset_record.ResetRecord(
        account=account,
        target=target,
        reset_at=utc_now(),
        seen=delivery.is_seen,
        expired=expired,
        delivery=reset_record.Delivery(method=delivery.method, to=to),
        by=current_holder(),
        correlation_id=run.document.correlation_id,
        audited=audited_value(audited) if audited is not None else None,
        audited_detail=audited.detail if audited is not None else None,
        policy_flags=policy_flags,
    )
    document = record.to_dict()
    # Invariant 2 against the serialised document rather than against the
    # writer's intentions, which is what it exists for: the type has no
    # field a password could go in, and this is what holds when a later delivery
    # method puts its own reference in `delivery.to`. An `AssertionError` -- a
    # programming error, not a configuration one -- so it is deliberately not
    # caught below.
    reset_record.assert_no_secret(document, secret=secret, token=token)
    try:
        # Unguarded: serialising two concurrent resets is the advisory lock's
        # job (UC-2 §3.3), and a compare-and-set here would buy nothing it
        # will not buy properly -- while failing forever on a path whose latest
        # version was deleted, which reads as `None` and is not version 0.
        journal.write(path, document, cas=None)
    except Exception as error:  # noqa: BLE001 -- never worth failing a done reset
        return _RecordFailure(path=path, reason=_finding(error).message)
    return None


def _reset_intent() -> list[str]:
    """What the plan says this run will do, before it does any of it.

    **One word, and the expiry is not a second one.** The seen path always
    expires, but `PASSWORD EXPIRE` is a *suffix* on the statement that sets the
    password rather than a statement of its own (UC-2 4.1), so there is nothing
    separate to promise -- and inventing an `expire_password` intent would put a
    word in the contract that names no action the driver reports.

    The unlock and the window close are left out for the opposite reason: both
    are real statements, and both are conditional on state the plan has not read.
    A plan naming a statement that then does not run is what invariant 8 exists
    to prevent.
    """
    return ["password_set"]


def _reset_exit(states: Sequence[str], *, stolen: bool = False, changed: int = 0) -> ExitCode:
    """Exit 4 where a target could not be reached, 0 otherwise -- `suspend`'s rule.

    A refusal is not a failure: `SKIPPED` is the guardrails working and
    `ACCOUNT_MISSING` is an ordinary fact about an estate.

    **A lost fence splits the same way `creds generate` splits it.** Exit
    7 asserts that nothing happened, so it is only right while nothing has: once
    one target's password has been reset and a later target's lock has been
    taken, the run is partial and says so with 4. Somebody holds a password the
    estate is no longer wholly consistent about, which is a worse thing to
    mislabel than a lock.
    """
    if stolen:
        return ExitCode.PARTIAL if changed else ExitCode.LOCK_HELD
    failed = set(states) - {reset.RESET, reset.SKIPPED, reset.ACCOUNT_MISSING}
    return ExitCode.PARTIAL if failed else ExitCode.SUCCESS


class _Declined(click.Abort):
    """The seen path's prompt, declined, with the row of the target it was asked on.

    Still a `click.Abort`, so the boundary exits 8 as before. The row comes out
    with it because that target's password was set before the prompt, and the
    caller reports it with the rows before it.
    """

    def __init__(self, row: _Reset) -> None:
        super().__init__()
        self.row = row


@dataclass(frozen=True)
class _Reset:
    """One (account, target) after `account reset-password` has looked at it."""

    account: str
    target: str
    state: str
    changed: bool
    detail: str | None = None
    #: ``ACCOUNT_STATUS`` as it was **read**, before anything was issued.
    status: str | None = None
    #: One entry per statement the driver considered: (kind, applied, detail).
    actions: tuple[tuple[str, bool, str | None], ...] = ()
    #: The delivery *method*, never a value and never a destination. `manual`'s
    #: destination is a person, by a route the tool did not carry (UC-2 3.1).
    delivered: str | None = None
    overridden: tuple[guardrails.Refusal, ...] = ()
    #: ``_Suspended.caveats``: never serialised, reported as `SOPULI-W018`.
    caveats: tuple[guardrails.Caveat, ...] = ()
    #: Under ``--dry-run``, whether this row cleared every gate.
    would_reset: bool = False
    duration_ms: int | None = None
    error: Error | None = None
    #: Why this reset's record could not be written, where one was attempted and
    #: failed (UC-2 3.4's second absence). **Never serialised as a result
    #: field**: the caller turns it into `SOPULI-W025` in ``diagnostics[]``,
    #: which is where a consumer already looks for what a run could not do.
    record_error: _RecordFailure | None = None
    #: Why this reset's notification could not be sent, where a channel was
    #: configured and failed. **Never serialised as a result field**, for
    #: `record_error`'s reason: the caller turns it into `SOPULI-W026` in
    #: ``diagnostics[]``, which is where a consumer already looks for what a run
    #: could not do.
    notify_error: str | None = None
    #: Why the 1Password item an `onepassword_share` delivery shared could not
    #: be deleted, so that it still holds the password (#446). **Never
    #: serialised as a result field**, for `record_error`'s reason: the caller
    #: turns it into `SOPULI-W061` in ``diagnostics[]``.
    left_behind: str | None = None
    #: The encryption of the connection the new password was sent over; ``None``
    #: where no password was sent. **Never serialised as a result field**: the
    #: caller turns it into SOPULI-W031/W032 in ``diagnostics[]``, once per
    #: target.
    encryption: Encryption | None = None
    #: **The wrapping token an unseen delivery returns, rendered, and it is
    #: secret-bearing** (UC-2 §6.6). This comment is the field's one statement
    #: about what it holds, and :class:`_Reset` is a plain frozen dataclass, so
    #: the generated ``__repr__`` renders this unredacted. Nothing calls it; the
    #: comment is what tells the next reader not to.
    #:
    #: **Never the seen path's password.** `_reset_one` prints that on the target
    #: that accepted it (#741), so it never travels in a row.
    #:
    #: **Never serialised**: `as_json` cannot reach it, and there is no field in
    #: the schema it could go in. It travels here because the caller prints it
    #: after the table, and in JSON mode sends it to stderr instead.
    shown: str | None = None
    #: What an auditor can act on about the hand-over, and **nothing that could
    #: perform it.** ``None`` where nothing was delivered anywhere --
    #: the seen path, a refused row -- and *present* where a delivery put the
    #: password somewhere, which is what the run document's section keys on rather
    #: than on either field being populated.
    #:
    #: A :class:`~sopuli.delivery.Handover` rather than the
    #: :class:`~sopuli.delivery.Receipt` it came from, deliberately: the receipt
    #: carries the token, and a row holding one would put a retrieval credential in
    #: a frozen dataclass's generated ``__repr__`` beside `shown`'s. One carrier for
    #: the secret is enough to reason about.
    handover: Handover | None = None
    #: Whether the database audits the DBA's routes to acting as the person
    #: (UC-2 §1, H10). ``None`` on the seen path, which does not check, and on a
    #: row that stopped before the check.
    audited: AuditCoverage | None = None

    def as_json(self) -> dict[str, Any]:
        return build_reset_result(
            self.account,
            self.target,
            state=self.state,
            changed=self.changed,
            actions=self.actions,
            status=self.status,
            delivered=self.delivered,
            handover=self.handover,
            overridden=self.overridden,
            duration_ms=self.duration_ms,
            error=self.error,
            audited=self.audited,
        )


#: UC-2 4.1's statements in the order the driver considers them, which is what
#: names the one a :class:`PartialAccountChangeError` stopped at: the one after
#: the last row in its ``completed``.
_RESET_STATEMENTS = (ACCOUNT_UNLOCK, PASSWORD_SET, ROLLOVER_FINISH)


def _with_restore(
    changes: Sequence[AccountChange], unrestored: Error | None, *, needed: bool = True
) -> tuple[AccountChange, ...]:
    """``changes``, with the set's detail saying whether the login's policy
    flags were set back after it (§6.3), so the run document tells a restored
    login from one left with its policy off. ``needed`` is false where both
    were off before, and stay off."""
    if not needed:
        note = "CHECK_POLICY and CHECK_EXPIRATION were off before, and stay off"
    elif unrestored is None:
        note = "CHECK_POLICY and CHECK_EXPIRATION set back"
    else:
        note = "CHECK_POLICY and CHECK_EXPIRATION not set back, so the policy is off"
    return tuple(
        replace(one, detail=f"password value set; {note}") if one.action == PASSWORD_SET else one
        for one in changes
    )


def _reset_actions(
    changes: Sequence[AccountChange], failed: Error | None = None
) -> tuple[tuple[str, bool, str | None], ...]:
    """The row's actions: every statement considered, and the one that failed.

    ``failed`` appends the statement after the last completed one, unapplied and
    carrying the server's message, so a partial row still names all it tried --
    `_expire_one`'s shape for the same error.

    **Named from the last completed row, not from how many there are.** The
    Oracle driver reports the unlock row even where it issued nothing, so a
    count would work against it today -- but the error does not
    promise a full prefix, and a driver that left the no-op row out would have its
    failed close reported as a second `password_set`.
    """
    done = tuple((one.action, one.changed, one.detail) for one in changes)
    if failed is None:
        return done
    after = _RESET_STATEMENTS.index(changes[-1].action) + 1 if changes else 0
    return (*done, (_RESET_STATEMENTS[after], False, failed.message))


class _DriverPartialError(Exception):
    """A `PartialAccountChangeError` that the driver's reset call raised.

    `_reset_one` builds a partial row only for this one: the same error from
    anywhere else is a fault, and becomes the generic ERROR row.
    """

    def __init__(self, error: PartialAccountChangeError) -> None:
        super().__init__(str(error))
        self.error = error


def _partial_reset(
    error: PartialAccountChangeError,
    *,
    account: str,
    target: str,
    status: str | None,
    started: float,
) -> _Reset:
    """The row for a reset that cleared a timed lock and then failed.

    `ERROR` at exit 4 like any failure, but ``changed`` is true and the unlock is
    reported as applied: the account is open on behalf of a reset that did not
    happen, and that is what somebody reading the row has to act on.
    """
    reported = _finding(error)
    return _Reset(
        account=account,
        target=target,
        state=check_states.ERROR,
        changed=True,
        detail=f"{error.completed[-1].detail}; then: {reported.message}",
        status=status,
        actions=_reset_actions(error.completed, reported),
        duration_ms=_elapsed(started),
        error=reported,
    )


def _reset_one(
    target: ExpandedTarget,
    account: str,
    run: Invocation,
    config: Config,
    *,
    delivery: Delivery,
    force: bool,
    keep_rollover: bool,
    preview: bool,
    record_at: str | None = None,
    backend: DeliveryBackend | None = None,
    channel: _NotifyChannel | None = None,
) -> _Reset:
    """One target: read the account, decide, draw, set, and hand it over.

    **The order is UC-2 6.4's, and on this path it is `ALTER USER` then print.**
    The irreversible step goes last, and what cannot be undone here is the
    printing: a password shown to a DBA has been shown, and one printed without
    having been set tells them something false, which they will then pass on. So
    the value on the screen is the account's password by the time anybody reads
    it. The unseen path takes the other order: the hand-over first, because the
    change ends the old password, then the change. `sopuli.handover.deliver_then`
    runs that order, and this function calls it on both paths: with no backend it
    only draws and runs the change.

    **The password is drawn after the state is read**, not before: the byte limit
    the policy is validated against is a property of the target, and a
    draw that ignored it would fail mid-statement on 21c and older.

    Under ``--dry-run`` the read still happens and nothing else does. A preview
    that skipped the read could not say which account is declared here, what
    state it is in, or which guardrail would stop it.
    """
    started = time.monotonic()
    session = None
    sent: Encryption | None = None
    try:
        try:
            session = _open_session(target, run, config)
            # Asked again on every MySQL target, as the encryption is: plan time
            # passes over a target it could not reach, and the server's
            # mandatory roles may have changed since. A few reads per rule.
            _refuse_mandatory_roles(session, config, target)
            state = session.describe_user(account)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            reported = _finding(error)
            return _Reset(
                account=account,
                target=target.name,
                state=check_states.ERROR,
                changed=False,
                detail=reported.message,
                duration_ms=_elapsed(started),
                error=reported,
            )

        decision = reset.decide(
            state,
            config=config,
            account=account,
            target=target.name,
            delivery=delivery,
            force=force,
        )
        status = state.status if state is not None else None
        overridden = decision.review.overridden if decision.review is not None else ()
        if not decision.proceed:
            _left_alone(account, target.name, decision.state, decision.detail)
            return _Reset(
                account=account,
                target=target.name,
                state=decision.state,
                changed=False,
                detail=decision.detail,
                status=status,
                overridden=overridden,
                duration_ms=_elapsed(started),
            )
        caveats = _caveats_of(decision.review)

        # **Whether the database audits the DBA's routes to this person** (UC-2
        # §1, H10), on the unseen path only: the seen path's exposure does not
        # depend on audit. Recorded and never acted on, so it is asked before
        # the preview returns, and it cannot fail the row: the driver answers
        # "unknown" for a read it could not make. `decision.proceed` means the
        # account was found, so `state` is not None here.
        assert state is not None
        audited = None if delivery.is_seen else session.audit_coverage(state.name)

        # **A reset's own refusals are asked before the preview returns**
        # (#671), so a dry run that says "would be reset" means the real run
        # gets past them too. Each is a read, and whether the policy can produce
        # a password inside this target's byte limit is asked without drawing
        # one. The real run asks them here as well, which is still the last
        # point before a password is drawn.
        keeper: _FlagKeeper | None = None
        kept: _KeptFlags | None = None
        try:
            keeper = _flag_keeper(session)
            # Asked again for a target `_require_seen_expiry` could not read.
            if delivery.is_seen:
                reset.require_seen_expiry(session.scope(), target=target.name)
            # The connection the password would cross, read again (#857).
            # `_require_encryption` refused the run before this unless it could
            # not reach the target.
            required = encryption_required_at(target, config, run.resolved)
            if required is not None:
                refusal = _unencrypted(
                    session.scope().encryption, target=target.name, location=required
                )
                if refusal is not None:
                    raise refusal
            named, policy = _reset_policy(config, account, target.name, state)
            # The plan-time check read every policy the file allows; this is
            # the one the run draws from (#1601, #1605).
            reset.refuse_unmasked_policy(delivery, named, policy, target)
            limit = session.byte_limit()
            require_feasible(policy, limit=limit, target=target.name)
            # A SQL Server login's flags, which the unseen reset turns off and
            # sets back (§6.3). Read here, so a login it refuses is refused in
            # a preview too.
            if not delivery.is_seen and keeper is not None:
                kept = _flags_for_reset(
                    keeper,
                    state.name,
                    run=run,
                    config=config,
                    target=target.name,
                    record_at=record_at,
                )
            # The store's policy, asked again on the name the database stores,
            # which is the path `vault_path` writes (UC-2 §6.6). Plan time asked
            # on the name as typed, so a name the database stores the same way
            # needs no second request.
            if backend is not None and backend.stored_name and state.name != account:
                backend.preflight(account=state.name, target=target.name)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            reported = _finding(error)
            return _Reset(
                account=account,
                target=target.name,
                state=check_states.ERROR,
                changed=False,
                detail=reported.message,
                status=status,
                overridden=overridden,
                caveats=caveats,
                duration_ms=_elapsed(started),
                error=reported,
                audited=audited,
            )

        if preview:
            # **Nothing below this line may run under --dry-run** (invariant 8),
            # and the first draft of this function proved why the rule is written
            # as a hard stop rather than a habit: `preview` was threaded in and
            # never read, so a dry run drew a password, issued the DDL and then
            # aborted at the prompt -- leaving the account expired with a password
            # nobody had seen. Found by running it, in the one way a test of the
            # code as written could not have been.
            return _Reset(
                account=account,
                target=target.name,
                state=decision.state,
                changed=False,
                detail=f"{decision.detail}; would be reset",
                status=status,
                overridden=overridden,
                caveats=caveats,
                would_reset=True,
                duration_ms=_elapsed(started),
                audited=audited,
            )

        # Set before the DDL, so a row for a DDL that failed still says what the
        # delivery could not delete (SOPULI-W061).
        receipt: Receipt | None = None
        wrote_flags = False
        partial: PartialAccountChangeError | None = None
        drawn: Secret | None = None

        def _delivered(made: Receipt | None) -> None:
            nonlocal receipt
            receipt = made

        def _change(secret: Secret) -> tuple[AccountChange, ...]:
            """The change itself, which `deliver_then` runs after the delivery."""
            nonlocal sent, wrote_flags, partial, drawn
            drawn = secret
            # Read before the call, and kept on a failure only where the driver
            # says the password's statement went out (`_carried`): a statement
            # the server refuses has still carried the password across the
            # network, and one the driver refused first has not.
            sent = session.scope().encryption
            # After delivery and just before the change: a flag record that
            # cannot be written stops the reset with the login as it was, and
            # one written for a change that then fails is taken out (§6.3).
            if kept is not None:
                wrote_flags = _record_flags_before(
                    kept,
                    path=record_at,
                    account=account,
                    target=target.name,
                    secret=secret,
                    token=receipt.token if receipt is not None else None,
                )
            try:
                return session.reset_password(
                    account,
                    secret,
                    expire=decision.expire,
                    keep_rollover=keep_rollover,
                )
            except PartialAccountChangeError as error:
                if not any(one.action == PASSWORD_SET for one in error.completed):
                    raise _DriverPartialError(error) from error
                partial = error
                return error.completed

        def _error_row(error: Exception) -> _Reset:
            """The ERROR row for a failure of the change or of its handling."""
            reported = _finding(error)
            flags_note = (
                _unrecord_flags(
                    kept,
                    error,
                    path=record_at,
                    account=account,
                    target=target.name,
                )
                if kept is not None and wrote_flags
                else None
            )
            return _Reset(
                account=account,
                target=target.name,
                state=check_states.ERROR,
                changed=False,
                detail=reported.message + (f" -- {flags_note}" if flags_note else ""),
                status=status,
                overridden=overridden,
                caveats=caveats,
                duration_ms=_elapsed(started),
                error=reported,
                encryption=sent if _carried(error) else None,
                audited=audited,
                left_behind=receipt.left_behind if receipt is not None else None,
            )

        try:
            # **UC-2 6.4's other order, and this is the branch that makes it
            # two orders rather than one.** The rule is that the
            # irreversible step goes last, and what is irreversible differs by
            # path: on the seen path it is the print, so the DDL comes first; on
            # an unseen one it is the DDL, because it kills the old password, so
            # the hand-over comes first.
            #
            # Compare the failures, which is how §6.4 argues it. Delivery fails
            # here and the DDL never runs: nothing has changed and **the
            # person's old password still works**, so nobody is worse off. A
            # change that fails after the delivery leaves the store holding a
            # value that authenticates nothing, and the old password works
            # still. The other order fails the other
            # way -- an account with a password nobody holds, and the person who
            # could not log in now cannot be helped by themselves either.
            #
            # The backend says which name it takes (`stored_name`).
            handed = deliver_then(
                policy,
                limit=limit,
                target=target,
                account=state.name if backend is not None and backend.stored_name else account,
                backend=backend,
                ddl=_change,
                on_delivered=_delivered,
            )
            changes = handed.changes
        except _DriverPartialError as marked:
            # The driver's call raised this, and only that call (`_change`
            # marks it): the unlock committed and the set did not. The
            # account's password is what it was, so on the unseen path the
            # token already made retrieves a value that authenticates
            # nothing -- 6.4's recoverable failure -- and nothing is handed
            # over. What the row must not do is say nothing changed.
            # Nothing was set, so flags written for it come out (§6.3).
            try:
                original = marked.error
                partial_note: str | None = None
                if kept is not None and wrote_flags:
                    partial_note = _unrecord_flags(
                        kept, original, path=record_at, account=account, target=target.name
                    )
                    wrote_flags = False
                row = _partial_reset(
                    original,
                    account=account,
                    target=target.name,
                    status=status,
                    started=started,
                )
                return replace(
                    row,
                    detail=f"{row.detail} -- {partial_note}" if partial_note else row.detail,
                    overridden=overridden,
                    caveats=caveats,
                    encryption=sent if _carried(original) else None,
                    audited=audited,
                    left_behind=receipt.left_behind if receipt is not None else None,
                )
            except AssertionError:
                raise
            except Exception as unexpected:  # noqa: BLE001 -- a per-target finding
                # Building this row failed: report that as the generic row.
                return _error_row(unexpected)
        except AssertionError:
            # Invariant 2 held against a record document: a fault, never a row.
            raise
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            return _error_row(error)

        if drawn is None:
            raise RuntimeError("the change ran without a drawn password")
        secret = drawn

        # The row is built **before** the hand-over, and that is not style.
        # `_hand_over` prompts, and declining raises `click.Abort`. Raised before
        # `document.results` is assigned, it would leave a run that had changed
        # and expired a password reporting only "aborted before completion". The
        # boundary's own docstring names that case as the one a document exists
        # for: *a confirmation declined halfway through is exactly when a
        # scheduler wants to know which targets were touched.*
        #
        # **A password that is set is handed over, even where closing the window
        # then failed.** The new password is live and the old one may work
        # until the window ends. On the seen path that is the exposure the close
        # exists to end (#541), so the row says so and the driver's hint says how
        # to close the window by hand. Withholding the password would be worse on
        # both paths: on the seen one nobody would hold an expired password that
        # is now the account's, and on the unseen one the token already made would
        # be thrown away. The row is still `ERROR` at exit 4, and the record and
        # the notification follow, because both hold what happened.
        unclosed = _finding(partial) if partial is not None else None
        # §6.3's step 4: the flags the change turned off, set back. A failure
        # leaves the password set and the policy off, so the row says so, and
        # the record keeps the flags for the next reset to set back.
        unrestored: Error | None = None
        if kept is not None and keeper is not None:
            if kept.need_restoring:
                try:
                    # The name the server stores, as the flags were read by.
                    keeper.restore_policy(state.name, kept.flags)
                except Exception as error:  # noqa: BLE001 -- the password is set; say so
                    unrestored = _finding(error)
            changes = _with_restore(changes, unrestored, needed=kept.need_restoring)
        problems: list[str] = []
        if unclosed is not None:
            problems.append(
                "the old password was not ended, so assume it still "
                f"works: {unclosed.message}" + (f" -- {unclosed.hint}" if unclosed.hint else "")
            )
        if unrestored is not None:
            problems.append(
                "the login's CHECK_POLICY and CHECK_EXPIRATION were not set "
                f"back, so its policy is off: {unrestored.message} -- the reset record keeps "
                "them, and the next reset of this login sets them back"
            )
        detail = "password set, but " + "; and ".join(problems) if problems else decision.detail
        failed = unclosed or unrestored
        row = _Reset(
            account=account,
            target=target.name,
            state=reset.RESET if failed is None else check_states.ERROR,
            changed=True,
            detail=detail,
            status=status,
            actions=_reset_actions(changes, unclosed),
            error=failed,
            delivered=delivery.method,
            handover=receipt.reported() if receipt is not None else None,
            left_behind=receipt.left_behind if receipt is not None else None,
            overridden=overridden,
            caveats=caveats,
            duration_ms=_elapsed(started),
            encryption=sent,
            audited=audited,
        )

        def journalled(one: _Reset) -> _Reset:
            """The record, written after the database and after delivery (§6.4).

            Nothing to write where no `reset_records:` block was declared, which
            is the documented mode `SOPULI-W024` already announced at plan time.
            """
            if record_at is None:
                return one
            return replace(
                one,
                record_error=_write_reset_record(
                    run,
                    config,
                    path=record_at,
                    account=account,
                    target=target.name,
                    delivery=delivery,
                    to=receipt.location if receipt is not None else None,
                    expired=decision.expire,
                    secret=secret,
                    token=receipt.token if receipt is not None else None,
                    audited=audited,
                    policy_flags=kept.flags if kept is not None and unrestored else None,
                ),
            )

        try:
            shown = _hand_over(
                secret,
                account=account,
                target=target.name,
                delivery=delivery,
                receipt=receipt,
            )
        except click.Abort as stop:
            # Carried out on the abort, so the caller can report it with the rows
            # before it. The row carries no password -- there is no field for
            # one -- so what survives is the fact of the mutation and nothing
            # that would make declining to look pointless.
            #
            # **Journalled too, and that is the point of doing it here.** The
            # password was set; a declined prompt changes what the operator saw
            # and not what the database holds, so a journal that skipped this
            # run would be missing the one reset that most needs explaining --
            # an account whose new password nobody received.
            raise _Declined(journalled(row)) from stop

        # **After the hand-over, and before the record.** Notifying before
        # `_hand_over` would be wrong on the seen path for a reason the unseen
        # path does not have: there, `_hand_over` is the delivery. It prompts,
        # declining aborts, and the password is then sitting on an account that
        # nobody has read -- so a notification sent beforehand says a password is
        # waiting when the only channel that could have carried it was refused.
        #
        # Notifying after covers both paths with one ordering rather than a branch:
        # on the unseen path `_hand_over` only renders a token it was already
        # handed, so it cannot fail and cannot reorder anything. The record still
        # comes last, because §6.4 says it holds what happened and a notification
        # is part of that.
        #
        # **A failure here never fails the run**, which is `SOPULI-W026` and UC-2
        # §3.4's argument one object over: the password has changed and the person
        # can fetch it, so ending the run would report a false negative about the
        # part that mattered. What is lost is that somebody must be told another
        # way, which is what the warning says.
        done = journalled(
            replace(
                row,
                notify_error=_notify(channel, account=account, target=target, receipt=receipt),
            )
        )
        if delivery.is_seen and shown is not None:
            # **Printed now, on the target that accepted it (#741)**, and not at
            # the end of the run. A prompt declined on a later target aborts the
            # run, and a password held back for the end was then never shown:
            # its account was left expired with a password nobody held. Every
            # guard has passed by this line, so printing here adds no emission;
            # it only moves the one there was.
            #
            # After the record, so UC-2 §3.1's order holds: the record is
            # written a moment before the password reaches the screen. To
            # stdout, the stream the terminal check was made about (§6.5), and
            # through the emitter, which strips the heading's colour when
            # colour is off.
            emitter = run.emitter()
            emitter.emit_text(shown)
            emitter.emit_text("")
            return done
        return replace(done, shown=shown)
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


def _refuse_personal_delivery_store(
    config: Config, delivery: Delivery, reached: Sequence[ExpandedTarget]
) -> None:
    """An unseen delivery may not reach an OCI or file store, whichever link names it.

    #1138 decided the OCI refusal and #1415 the file one.

    A method's own ``vault:`` is checked when the file is read
    (:mod:`sopuli.config.references`). The rest of :func:`_delivery_store`'s
    chain, the target's ``vault:`` and ``defaults.vault``, depends on which
    targets the run reaches, so it is checked here, per target. The seen path,
    ``one_time_link`` and ``onepassword_share`` write to no store.
    """
    if (
        delivery.is_seen
        or delivery.one_time_link is not None
        or delivery.onepassword_share is not None
    ):
        return
    checked: set[str] = set()
    for target in reached:
        link = _delivery_store_link(config, delivery, target)
        if link is None:
            continue
        name, at = link
        # §10 per target, because it depends on the target's environment
        # (#1435): the delivered password is a prod account's.
        refuse_non_production_store(
            config,
            name,
            target=target,
            what="the delivered password",
            verb="would be written into",
            at=at,
        )
        if name in checked:
            continue
        checked.add(name)
        refuse_personal_on(
            config,
            name,
            at=at,
            what=f"the store `delivery.method: {delivery.method}` delivers into on {target.name}",
        )


def _delivery_store_link(
    config: Config, delivery: Delivery, target: ExpandedTarget
) -> tuple[str, KeyPath] | None:
    """The store :func:`_delivery_store`'s chain picks for ``target``, and the key
    that named it, or ``None`` when the chain runs out. One chain for the
    delivery and for :func:`_refuse_personal_delivery_store`."""
    if delivery.vault:
        return delivery.vault, ROOT.key("delivery").key(delivery.method).key("vault")
    if target.target.vault:
        return target.target.vault, declared_at(target, "vault")
    if config.defaults.vault:
        return config.defaults.vault, ROOT.key("defaults").key("vault")
    return None


def _delivery_store(config: Config, delivery: Delivery, target: ExpandedTarget) -> str:
    """Which `vaults:` entry an unseen delivery writes into.

    §3's chain, minus the ref prefix that has no equivalent here: the method's own
    `vault:`, then the target's, then `defaults.vault`. Reused rather than
    reinvented because an operator who has learned where a rotation's document
    goes should not have to learn a second resolution to find out where a handover
    goes.

    **Not `reset_records.vault`.** UC-2 §3.5 keeps the journal and the delivery
    target apart as two objects with two lifetimes; defaulting one to the other
    would make an estate that had them equal indistinguishable from one that never
    chose.

    Refused rather than guessed when the chain runs out, which is invariant 4 read
    for a store: a delivery with nowhere to deliver is knowable before a password
    is drawn.
    """
    link = _delivery_store_link(config, delivery, target)
    if link is None:
        raise _no_delivery_store(delivery)
    return link[0]


def _no_delivery_store(delivery: Delivery) -> RefusedError:
    """The refusal for an unseen delivery whose store chain runs out."""
    return RefusedError(
        f"`delivery.method: {delivery.method}` has no store to deliver into",
        at=ROOT.key("delivery").key(delivery.method).key("vault"),
        hint=(
            "name one under the method, on the target, or as `defaults.vault` -- the "
            "same chain a secret ref walks. A store is not guessed at, because the "
            "wrong one would hand somebody else's vault a working password"
        ),
    )


@dataclass(frozen=True)
class _NotifyChannel:
    """A channel proved usable before the run connected to anything.

    Holds the three things sending needs and none of them can fail once this
    exists: the settings, the imported sender, and the resolved URL. Building it
    is what may refuse, and it is built at plan time.
    """

    notify: Notify
    sender: ModuleType
    url: Secret


def _notify_channel(delivery: Delivery) -> _NotifyChannel | None:
    """The channel a reset will notify through, resolved before anything connects.

    ``None`` where no `notify:` block was configured, which is not a failure to
    notify -- an estate chose that, and `config validate` is where the choice is
    reported.

    **Invariant 4, and the reason this is not inside :func:`_notify`.** Three things
    here can fail for reasons knowable in advance, and all must fail early:

    - the client may not be installed, which :func:`~sopuli.notify.registry.resolve`
      turns into `SOPULI-20003` at exit 9. `_notify` catches everything so that a
      dead webhook cannot fail a reset that already worked, and inside it this
      would be swallowed too -- turning ADR-006's E5 contract into a warning
      issued after the password changed;
    - the URL may not resolve, because the environment variable or the file the
      `MaterialRef` names is absent. A missing variable leaves nobody told, as a
      refused request does, but the timing differs: a refused request is news and
      an unset variable is a configuration error, and the second one is
      answerable before a password is drawn;
    - the URL may not be ``https://``, and not to a loopback host, which would
      send the chat token in clear. The file cannot show the URL, so this is the
      first place it can be refused.

    What is left to fail at send time is the send, which is what `SOPULI-W026` is
    for.
    """
    notify = delivery.notify
    if notify is None:
        return None
    # Imported on first use, ADR-006 rule 1: `webhook` reaches `httpx`, and an
    # offline verb must not load a module that does.
    sender = notify_registry.resolve(notify.method)
    url = resolve_material(
        notify.webhook.url,  # type: ignore[union-attr]
        env=material_environment(),
        where="delivery.notify.webhook.url",
    )
    sender.check_url(url)
    return _NotifyChannel(notify=notify, sender=sender, url=url)


def _notify(
    channel: _NotifyChannel | None,
    *,
    account: str,
    target: ExpandedTarget,
    receipt: Receipt | None,
) -> str | None:
    """Say a password is waiting, or why nobody could be told.

    ``None`` both when it worked and when no channel is configured -- an estate
    that configured none has not failed to notify, and a return value that
    distinguished the two would invite a caller to warn about a choice somebody
    made.

    **Never raises**, and by here that claim covers a small surface:
    :func:`_notify_channel` has already imported the sender and resolved
    the URL, so what remains is rendering and one POST. Every failure comes back as
    a string the caller turns into `SOPULI-W026`, for UC-2 §3.4's argument one
    object over -- the password has changed and the person can fetch it, so ending
    the run would report a false negative about the part that mattered.

    **Nothing here can reach the password.** It is not a parameter, and what the
    channel sends is rendered from :class:`~sopuli.notify.Facts`, which has no
    field one could occupy. That is §6.1 made structural rather than checked here.
    """
    if channel is None:
        return None
    try:
        message = render_notification(
            channel.notify,
            NotifyFacts(
                account=account,
                target=target.name,
                expires_at=receipt.expires_at if receipt is not None else None,
            ),
        )
        channel.sender.send(channel.url, message)
    except Exception as error:  # noqa: BLE001 -- never worth failing a done reset
        return _finding(error).message
    return None


def _refuse_undeliverable(
    run: Invocation, config: Config, delivery: Delivery, reached: Sequence[ExpandedTarget]
) -> Secret | None:
    """Refuse what :func:`_delivery_backends` would refuse, without connecting.

    Called before the plan, any event and any login (#1257), `--dry-run`
    included, so these refusals neither follow a yes nor let a preview say
    "would be reset". Nothing here opens a socket:

    * `onepassword_share`: the SDK imports, and, on a real run, the service
      account's token resolves. The token is returned, so it is read once and
      :func:`_delivery_backends` uses it. A preview does not need it.
    * `one_time_link`: `httpx` and `pysequoia` import.
    * `vault_path` and `vault_wrapped`: each target's delivery store is named
      and declared, its `vaults:` entry is one the method can use (exit 5), and
      its client is installed (exit 9), which is asked without importing it
      (:func:`~sopuli.store.registry.require_installed`), so a preview loads
      no HTTP client. Fitness first: an entry the method can never
      use is not worth installing a client for.

    The store login, `vault_path`'s capabilities check, Yopass's `/config` and
    the 1Password login stay in :func:`_delivery_backends`, after the answer: an
    operator who answers no has not logged in to the delivery store. A refusal
    from one of those can still follow a yes.
    """
    if delivery.is_seen:
        return None
    if delivery.onepassword_share is not None:
        # Imported here, for `_delivery_backend`'s reason.
        from sopuli.delivery import onepassword

        onepassword.check_installed()
        if run.dry_run:
            return None
        return resolve_material(
            delivery.onepassword_share.token,
            env=material_environment(),
            where=f"delivery.{onepassword.METHOD}.token",
        )
    if delivery.one_time_link is not None:
        from sopuli.delivery import yopass

        yopass.check_installed()
        return None
    from sopuli.delivery import vault_path, vault_wrapped

    declared = {vault.name: vault for vault in config.vaults}
    checked: set[str] = set()
    for target in reached:
        link = _delivery_store_link(config, delivery, target)
        if link is None:
            raise _no_delivery_store(delivery)
        name, at = link
        if name in checked:
            continue
        checked.add(name)
        dangling(name, set(declared), noun="vault", section="vaults", at=at)
        vault = declared[name]
        if delivery.vault_path is not None:
            vault_path.refuse_unfit(vault)
        else:
            vault_wrapped.refuse_unfit(vault)
        store_registry.require_installed(vault)
    return None


def _delivery_backends(
    run: Invocation,
    config: Config,
    delivery: Delivery,
    reached: Sequence[ExpandedTarget],
    *,
    account: str,
    onepassword_token: Secret | None,
) -> dict[str, DeliveryBackend]:
    """One backend per target, built before a password is drawn (invariant 4).

    :func:`_refuse_undeliverable` has already refused what the config alone
    decides, and resolved ``onepassword_token`` for a real `onepassword_share`
    run.

    Empty on the seen path, which delivers through the terminal and has no
    backend, and empty under ``--dry-run``: a preview delivers nothing, so it
    needs nothing to deliver with, and opening the store would make a preview
    require credentials the run it previews would use and it would not. That is
    UC-2 §6.5's preview exemption read for a capability rather than for a guard.

    One per target rather than one per run, because the store is resolved through
    §3's chain and a target may name its own. The run's client cache makes a
    shared store one connection anyway.

    Each backend's ``preflight`` runs here on ``account`` as typed. On
    `vault_path` that is the plan-time check of the store's policy (UC-2 §6.6).
    On `one_time_link` it reads the Yopass server's `/config`.

    **`one_time_link` has one backend for every target.** It uses no store, so
    nothing differs by target, and one backend reads the server's `/config` once.
    It is built here, not in :func:`_delivery_backend`, whose job is to open one
    store per target.

    **A `--dry-run` still runs `one_time_link`'s preflight.** Reading `/config`
    needs no credential, and a preview that said "would be reset" for a server
    the real run refuses would be wrong about what the run will do. Nothing is
    returned, so nothing is delivered.

    **`onepassword_share` has one backend for every target too**, for
    `one_time_link`'s reason. Its preflight logs in with the service account
    and checks the vault and the account's sharing policy (#446). A `--dry-run`
    skips it, as it skips opening a store: it needs the token, which a preview
    does not ask for. :func:`_refuse_undeliverable` checked that the SDK
    imports, which needs no token, so a preview refuses a host the real run
    would refuse.
    """
    if delivery.is_seen:
        return {}
    if delivery.onepassword_share is not None:
        if run.dry_run:
            return {}
        # Imported here, for `_delivery_backend`'s reason.
        from sopuli.delivery import onepassword

        # Resolved once, by `_refuse_undeliverable`, before the plan. A token
        # still missing here is a fault in sopuli, raised rather than asserted
        # so no backend is ever built without it.
        if onepassword_token is None:
            raise InternalFaultError(
                f"`delivery.method: {onepassword.METHOD}` has no resolved token",
                hint="this is a fault in sopuli: the token is resolved before the plan",
            )
        shared = delivery.onepassword_share
        share = onepassword.OnePassword(
            onepassword_vault=shared.onepassword_vault,
            ttl=shared.ttl,
            token=onepassword_token,
        )
        backends: dict[str, DeliveryBackend] = {target.name: share for target in reached}
    elif delivery.one_time_link is not None:
        # Imported here, for `_delivery_backend`'s reason.
        from sopuli.delivery import yopass

        settings = delivery.one_time_link
        link = yopass.Yopass(
            base_url=settings.base_url,
            ttl=settings.ttl,
            split_key=settings.split_key,
            public_host=settings.public_host,
        )
        link.preflight(account=account, target=reached[0].name if reached else "")
        if run.dry_run:
            return {}
        backends = {target.name: link for target in reached}
    elif run.dry_run:
        return {}
    else:
        backends = {
            target.name: _delivery_backend(run, config, delivery, target) for target in reached
        }
    for target_name, backend in backends.items():
        backend.preflight(account=account, target=target_name)
    return backends


def _delivery_backend(
    run: Invocation, config: Config, delivery: Delivery, target: ExpandedTarget
) -> DeliveryBackend:
    """The backend one unseen delivery goes through, opened from the run's cache.

    One client per store per run, so a reset whose journal and whose
    cubbyhole live in the same vault authenticates to it once.

    One branch per unseen method this build serves that writes to a store.
    `one_time_link` and `onepassword_share` write to none, so
    :func:`_delivery_backends` builds them.
    """
    # Imported here rather than at module scope, for the reason the store registry
    # imports its backends on first use (ADR-006 rule 1). Nothing above this line
    # needs `httpx`, and an offline command must not load a module that does.
    from sopuli.delivery import vault_path, vault_wrapped

    name = _delivery_store(config, delivery, target)
    store = _stores_for({name}, config, run=run)[name]
    if delivery.vault_path is not None:
        settings = delivery.vault_path
        return vault_path.for_store(store, vault=name, ttl=settings.ttl, prefix=settings.prefix)
    wrapped = delivery.vault_wrapped
    if wrapped is None:  # pragma: no cover -- unreachable through a config file
        # Unreachable through a file: `_require_sub_block` and `_build_wrapped`
        # between them guarantee the block is populated whenever the method is
        # selected. It is a refusal rather than an empty string anyway, because
        # `ttl=""` sends an empty `X-Vault-Wrap-TTL` and
        # surfaces as Vault declining to wrap -- a message about a stripped header
        # rather than about a missing TTL, after a password has been drawn. The
        # module's own rule is that it must not guess.
        raise RefusedError(
            f"`delivery.method: {delivery.method}` has no settings, so no TTL is known",
            at=ROOT.key("delivery").key(delivery.method),
            hint="write a `ttl` under the method (UC-2 6.3)",
        )
    return vault_wrapped.for_store(store, vault=name, ttl=wrapped.ttl)


def _reset_policy(
    config: Config, account: str, target: str, state: UserState | None
) -> tuple[str, PasswordPolicy]:
    """The name of the policy this account's password is drawn from, and the
    policy.

    The one policy the rules that admit the account name, and
    `defaults.policy` where none names one, whatever order they are written in
    (:func:`~sopuli.personal.policy_for`, #1605). Several rules may admit one
    personal account, where an application binding has one entry, so this is
    not `bindings.py`'s chain; it ends at the same `defaults.policy`.
    """
    named = (
        policy_for(config, state.name, target, profile=state.profile, roles=state.roles)
        if state is not None
        else config.defaults.policy
    )
    if named is None:
        raise ConfigError(
            f"no password policy for {account}",
            hint=(
                "name one on the `personal_accounts:` entry that declares it, or set "
                "`defaults.policy:`"
            ),
        )
    dangling(named, {policy.name for policy in config.policies}, noun="policy", section="policies")
    policy = policy_named(config, named)
    assert policy is not None, "dangling() refused a name `policies:` does not have"
    return named, policy


def _hand_over(
    secret: Secret,
    *,
    account: str,
    target: str,
    delivery: Delivery,
    receipt: Receipt | None = None,
) -> str | None:
    """Show whatever the operator has to act on, and return it rather than print.

    **The one call into the seen path's reveal**, and the only place in `cli.py`
    that can reach it. Everything that makes it allowable was established before
    the run connected: the method is `manual`, the output is text, stdout and
    stdin are terminals (`reset.refuse_seen_path`), and `force_expire: true` was
    written in the file (the config layer). What is left is the prompt.

    **The prompt is asked here, after the password is set**, which is 6.4's
    ordering: the value being shown is by then the account's real password. It is
    asked on stderr and answered on stdin, which `reset.refuse_seen_path` has
    checked is a terminal (#853), and declining raises -- there
    is nothing to undo, and the operator has simply chosen not to look, which
    leaves the account holding a password nobody has seen. That is a lockout the
    next reset fixes, and it is what "aborted" has to mean here.

    **An unseen method returns the hand-over instead.** §6.1 bars the wrapping
    token from the notify channel and the tool carries no other, so the token
    comes back to the DBA to pass on out of band.
    The password still goes nowhere near the screen -- the *token* is what prints,
    and `output/delivery_view.py` holds the argument for that being allowed.

    **No prompt on that path, and no terminal check.** Both guards are about
    somebody reading a working password off a screen; a token is not one, and the
    pipe a handover script needs is the thing `manual` forbids on purpose.
    """
    if not delivery.is_seen:
        return (
            render_handover(receipt, account=account, target=target)
            if receipt is not None
            else None
        )
    _confirm(
        f"show the new password for {account} on {target} on this terminal?",
        abort=True,
        err=True,
    )
    return render_password(secret, account=account)


@account_group.command("list")
@target_selector_options
@click.option(
    "--account",
    "account",
    metavar="NAME",
    help="Show only this account. Filters the resolved set; it cannot extend it.",
)
@global_options
def account_list_command(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    groups: tuple[str, ...],
    account: str | None,
    run: Invocation,
) -> str:
    """Resolve `personal_accounts:` and show what it matched.

    The command reads no password and writes nothing. `personal_accounts:` can
    declare accounts by a rule over a database profile or role, so the
    config alone does not list them. This command applies the rules on each
    selected target, and shows each account with the rule that matched it and
    the account's state in the database.

    It shows two dates. DB_PW_CHANGED is the database's own password-change
    date. RESET_AT is the date the reset journal recorded. They come from
    different clocks and answer different questions, so the command keeps them
    apart. On the unseen path, a database date later than RESET_AT means
    someone changed the password after the tool delivered it.

    When a date is empty, a warning says why: SOPULI-W021 that the database
    gave no date, SOPULI-W023 that no journal is configured, and SOPULI-W054
    that the journal could not be opened or read.

    The tool refuses a rule that names a profile or role the database does not
    have, because that is a misspelling. A rule that matches no accounts is not
    an error: it is a true answer about the estate today.
    """
    document = run.document

    # The target selectors only. `--account` is **not** one of them here, and
    # that is the whole of H1's amendment showing up in the command line:
    # `refuse_unknown` compares an account name against what `applications:`
    # declares, so passing a personal account through it would refuse every name
    # this verb exists to report -- and a *predicate* name is not in the file at
    # all, so nothing in the config layer could validate it. It filters the
    # resolved set instead, after the database has said who is in it, which is
    # UC-2 2's rule for the flag: it narrows, it never widens.
    selection = selected(selectors, targets, (), groups, ())
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    reached = config.expanded_targets
    if not reached:
        document.finish(ExitCode.SUCCESS, Summary())
        return "no targets selected"
    if account is not None:
        # A bare name names no MySQL account, so as a filter it would match
        # nothing and say so as if it were an answer.
        _refuse_a_bare_mysql_name(account, reached)
    _refuse_unresolvable_rules(reached, run, config)

    unjournaled = no_reset_journal() if config.reset_records is None else []
    document.diagnostics.extend(unjournaled)

    rows: list[account_list.Row] = []
    errors = 0
    unread = _JournalFailures()
    unseen: list[Diagnostic] = []
    unanswered = 0
    for target in reached:
        found, failed = _list_one(target, run, config, wanted=account, unread=unread)
        rows.extend(found)
        errors += failed
        unanswered += sum(1 for row in found if row.target_failed)
        # Neither MySQL's `mysql.user` (#1225) nor MariaDB's optional view
        # (#1479, #1500) holds the block after failed logins. A locked account
        # cannot log in anyway.
        if target.target.type in (MYSQL, MARIADB) and any(
            row.state is not None and not row.state.locked for row in found
        ):
            unseen.append(failed_login_block_unread(target.name, target.target.type))
    document.diagnostics.extend(unseen)

    # Only a target that answered reads the journal, so this needs no `answered`.
    unreadable: list[Diagnostic] = []
    if unread.first is not None:
        store, reason = unread.first
        unreadable.append(reset_journal_unread(store, unread.rows, reason))
    document.diagnostics.extend(unreadable)
    document.results = [build_account_list_result(row) for row in rows]
    document.finish(ExitCode.PARTIAL if errors else ExitCode.SUCCESS, summarise_account_list(rows))
    # Where no target answered there is no RESET_AT to explain, and a note about
    # the journal would point the reader away from the unreachable targets.
    answered = unanswered < len(reached)
    notes = [one.message for one in unjournaled] if answered else []
    notes.extend(one.message for one in unreadable)
    notes.extend(one.message for one in unseen)
    return render_account_list(rows, run_notes=notes)


def _refuse_unresolvable_rules(
    reached: Sequence[ExpandedTarget],
    run: Invocation,
    config: Config,
    *,
    members: bool = True,
) -> None:
    """Refuse a `profile:` or `role:` rule a target cannot resolve, before
    anything is listed or changed (invariant 4, #1598, #1603).

    :func:`_list_one` resolves the rules outside its per-target ``try``, so a
    refusal there would end the run after earlier targets' rows were read.
    The `account` verbs that change an account ask it too (#1603). They admit
    an account by the profile and roles it holds, so without this a rule
    that names nothing would only leave the account undeclared, and the run
    would report it skipped, not the typo.

    A `profile:` rule on a product with no profiles is refused from the
    target's type, before any target is opened: the registry's
    ``no_profiles``. Any other `profile:` or `role:` rule is asked on the
    target, with one more connection per target that has one, and refused
    with the driver's own error: a missing capability, exit 5, naming it; a
    role MySQL makes mandatory, MariaDB reaches through `PUBLIC`, or SQL
    Server gives every login, exit 9; a read the server refuses; and a
    profile or role the target does not have.

    The listing resolves each rule as it will while listing, by
    :func:`_resolve_rule`, so every refusal it could meet there, the member
    read's included, comes here instead. The verbs pass ``members=False``
    and ask only :func:`_refuse_unnamed`: a verb reads no rule's members, so
    a refusal only the member read raises is not one a verb could meet.

    A target that cannot be opened is passed over, as
    :func:`_refuse_uncomparable` passes it, and so is one whose session is
    lost while it is read (category ``connectivity``), or that fails with an
    error the driver did not wrap: the run reports each on the target's row,
    or meets the fault itself.

    The claims the opens record in ``run.clusters`` are put back afterwards,
    so the listing, which opens every target in order, decides which of two
    targets on one server is refused.
    """
    predicates = {
        target.name: [
            rule for rule in account_list.rules_on(config, target.name) if rule.is_predicate
        ]
        for target in reached
    }
    for target in reached:
        no_profiles = DRIVERS[target.target.type].no_profiles
        if no_profiles is not None and any(
            rule.profile is not None for rule in predicates[target.name]
        ):
            raise UnsupportedCapabilityError(
                PROFILE_MANAGEMENT, target=target.name, hint=no_profiles
            )
    claims = dict(run.clusters)
    try:
        for target in reached:
            if not predicates[target.name]:
                continue
            try:
                session = _open_session(target, run, config)
            except Exception:  # noqa: BLE001 -- the listing reports it, per target
                continue
            try:
                for rule in predicates[target.name]:
                    if members:
                        _resolve_rule(session, rule, target)
                    else:
                        _refuse_unnamed(session, rule, target)
            except DriverError as error:
                # A session lost while reading says nothing about the rule,
                # as a target that cannot be opened says nothing.
                if error.category != "connectivity":
                    raise
            except click.ClickException:
                raise  # the rule names nothing: `_no_such_predicate`
            except Exception:  # noqa: BLE001 -- unwrapped: the run reports it, per target
                pass
            finally:
                with suppress(Exception):
                    session.close()
    finally:
        run.clusters.clear()
        run.clusters.update(claims)


@dataclass
class _JournalFailures:
    """The rows the reset journal could not answer for, and why (#929).

    The first store and reason are kept and the rows are counted. A revoked token
    or a down vault fails every read the same way, so one reason says what
    happened.

    ``dead`` is set when the store failed as a whole: it could not be opened, or
    a read failed other than by a refusal. Nothing is read after that, so four
    hundred accounts do not wait out one unreachable vault's timeout four hundred
    times. A refusal does not set it, because a token's policy is per path and
    the next record may be readable.
    """

    rows: int = 0
    first: tuple[str, str] | None = None
    dead: bool = False

    def failed(self, store: str, reason: str) -> None:
        """One row the journal could not answer for."""
        self.rows += 1
        self._keep(store, reason)

    def store_failed(self, store: str, reason: str) -> None:
        """The store as a whole: nothing more is read from it."""
        self.dead = True
        self._keep(store, reason)

    def _keep(self, store: str, reason: str) -> None:
        if self.first is None:
            self.first = (store, reason)


def _store_reason(error: Exception) -> str:
    """A store's error as one reason, with its hint, which says what to do next."""
    found = _finding(error)
    return f"{found.message} -- {found.hint}" if found.hint else found.message


def _open_journal(run: Invocation, config: Config, unread: _JournalFailures) -> SecretStore | None:
    """:func:`_reset_journal`, tried once per run, and never raising.

    A store that could not be opened marks ``unread`` dead and is not dialled
    again, so nine targets do not wait out one login failure nine times. Its rows
    are counted where they are read, in :func:`_reset_at`.
    """
    records = config.reset_records
    if records is None or unread.dead:
        return None
    try:
        return _reset_journal(run, config)
    except Exception as error:  # noqa: BLE001 -- history is not worth failing a listing over
        unread.store_failed(records.vault, _store_reason(error))
        return None


def _list_one(
    target: ExpandedTarget,
    run: Invocation,
    config: Config,
    *,
    wanted: str | None,
    unread: _JournalFailures,
) -> tuple[list[account_list.Row], int]:
    """One target: resolve every rule that applies, then describe what they named.

    **The predicates are resolved first and the accounts described second**, on
    one connection. Resolution is one query per rule and description is one per
    account, so an estate declaring four hundred developers by profile spends one
    query to learn who they are -- the arrangement the predicate exists for.

    A target that cannot be reached is one failed target and not a failed run: an
    estate of nine PDBs with one down should still report the other eight, which
    is the rule every other multi-target verb here follows.
    """
    session = None
    try:
        try:
            session = _open_session(target, run, config)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            return [_unreachable_row(target, _finding(error))], 1

        named = _declared_names(session, config, target, wanted=wanted)
        if named:
            _warn_if_view_broken(run, target, session)
        journal = _open_journal(run, config, unread) if named else None
        rows: list[account_list.Row] = []
        failed = 0
        for name, rule in named:
            try:
                rows.append(
                    _describe_row(session, name, target, config, journal=journal, unread=unread)
                )
            except DriverError as error:
                # One account the driver refuses to describe, such as a MySQL
                # role member on another plugin, is one failed row, not a
                # failed listing (#1225). That refusal is about the account,
                # `config`; anything else, such as a dropped session or a
                # refused read, is about the target and ends it, as before.
                if error.category != "config":
                    raise
                rows.append(_undescribed_row(target, name, rule, _finding(error)))
                failed += 1
        return rows, failed
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


def _declared_names(
    session: Any,
    config: Config,
    target: ExpandedTarget,
    *,
    wanted: str | None,
) -> list[tuple[str, PersonalAccountRule]]:
    """Every account the declaration admits here, once each, with the first
    rule that named it.

    **Deduplicated across rules, by the product's comparison.** An account may
    be admitted by more than one rule -- UC-2 2 calls that ordinary -- and an
    enumerated rule yields the *file's* spelling while a predicate yields the
    *dictionary's*. So ``acme_dev_alice`` enumerated and ``ACME_DEV_ALICE``
    carrying the profile are one person, and must be one row. A listing that
    shows one account twice is worse than one that omits it: it misreports the
    size of the whitelist an operator is reviewing. On MySQL ``jdoe@%`` and
    ``JDOE@%`` are two accounts, and two rows (#1225). On PostgreSQL a role
    name is case-sensitive, so ``acme_dev_alice`` enumerated and a predicate's
    quoted ``"ACME_DEV_ALICE"`` are two roles, and two rows; ``ACME_DEV_ALICE``
    enumerated and a predicate's ``acme_dev_alice`` are one, as the verbs take
    them (:func:`~sopuli.config.products.postgres_role_key`, #1855).

    First occurrence wins, so file order leads and predicates fill in behind it,
    which keeps a reviewer's listing aligned with the file they are reading it
    against.

    ``--account`` filters here, after resolution, by the same comparison. UC-2
    2's rule for the flag: it narrows the resolved set and never extends it.
    """
    resolved = [
        (rule, _resolve_rule(session, rule, target))
        for rule in account_list.rules_on(config, target.name)
    ]
    key: Callable[[str], object] = account_key(target.target.type)
    if target.target.type == POSTGRESQL:
        # A predicate's names are the server's spelling.
        roles = {name for rule, names in resolved if not rule.accounts for name in names}
        key = partial(postgres_role_key, roles=roles)
    seen: dict[object, tuple[str, PersonalAccountRule]] = {}
    for rule, names in resolved:
        for name in names:
            seen.setdefault(key(name), (name, rule))

    named = list(seen.values())
    if wanted is not None:
        same = account_matcher(target.target.type)
        named = [(name, rule) for name, rule in named if same(name, wanted)]
    return named


def _resolve_rule(
    session: Any, rule: PersonalAccountRule, target: ExpandedTarget
) -> tuple[str, ...]:
    """The names a rule admits on this target, refusing a predicate that misspells."""
    if not rule.is_predicate:
        return account_list.enumerated_names(rule)

    _refuse_unnamed(session, rule, target)
    if rule.profile is not None:
        return tuple(session.accounts_matching(profile=rule.profile))
    return tuple(session.accounts_matching(role=rule.role))


def _refuse_unnamed(session: Any, rule: PersonalAccountRule, target: ExpandedTarget) -> None:
    """Refuse a predicate whose profile or role the target does not have: the
    question :func:`_resolve_rule` asks before it reads the members, and the
    only one the `account` verbs ask (#1603), so the two cannot drift apart."""
    if rule.profile is not None and session.resolve_profile(rule.profile) is None:
        raise _no_such_predicate(target, "profile", rule.profile)
    if rule.role is not None and session.resolve_role(rule.role) is None:
        raise _no_such_predicate(target, "role", rule.role)


def role_members(session: Any, role: str) -> tuple[str, ...] | None:
    """Every account a `role:` predicate admits, or ``None`` where the role does not exist.

    The two reads UC-2 §2 asks for: whether the role exists, then its members
    through any chain. `account list` refuses ``None`` as a misspelling;
    `report accounts` takes it as no members (#1469). One function for both,
    so the listing and the report admit the same accounts.
    """
    if session.resolve_role(role) is None:
        return None
    return tuple(session.accounts_matching(role=role))


def _no_such_predicate(target: ExpandedTarget, noun: str, name: str) -> click.ClickException:
    """UC-2 2's refusing half, worded so the other half is visible in it.

    The message says both rules at once because an operator meeting this needs to
    know that the *other* empty answer is fine: a predicate matching nothing is a
    true answer about today's estate, and only a predicate naming nothing is a
    typo. Saying only the first would teach the wrong lesson about the second.
    """
    return click.ClickException(
        f"target {target.name!r} has no {noun} {name!r}, which `personal_accounts:` "
        f"declares a predicate over -- a predicate that matches no accounts is an "
        f"answer, and one that names nothing is a typo"
    )


def _reset_journal(run: Invocation, config: Config) -> SecretStore | None:
    """The store UC-2's reset records live in, or ``None`` where none is declared.

    Opened once per run rather than once per account, for :func:`_stores_for`'s
    own reason: a store is a client, and an estate with four hundred developers
    in one vault should authenticate once. The run's client cache does that for
    a store that opened, and `account list` calls this through
    :func:`_open_journal`, which does not try again after a failure.

    ``None`` is the documented mode, not a failure (UC-2 3.4): a configuration
    with no `reset_records:` block keeps no journal, `SOPULI-W023` says so, and
    the listing still reports everything else.
    """
    records = config.reset_records
    if records is None:
        return None
    opened = _stores_for({records.vault}, config, run=run)
    return opened.get(records.vault)


def _reset_at(
    journal: SecretStore | None,
    config: Config,
    target: ExpandedTarget,
    account: str,
    *,
    unread: _JournalFailures,
) -> str | None:
    """What the journal says about this account's last reset, if anything.

    **Three absences, one rendering, and two of them are findings.** No journal
    configured is `SOPULI-W023`, raised once for the run. A journal with no
    record for this account is not a finding at all -- nobody has reset them
    through this tool -- and gets no code. A journal that could not be read, or a
    record with no `reset_at` in it, is added to ``unread``, and `account list`
    reports it once for the run as `SOPULI-W054`, with the first reason.

    Never raises. A listing verb that failed because a *metadata* store was
    unreachable would be refusing to describe an estate over its history, which
    is the priority inversion UC-2 3.4 rules out for the reset and which applies
    at least as strongly to a read.
    """
    records = config.reset_records
    if records is None:
        return None
    if unread.dead:
        unread.rows += 1
        return None
    if journal is None:
        return None
    try:
        # Inside the guard: a name that is not one path segment has no record path.
        path = reset_record.record_path(
            records, target=target.name, account=account, product=target.target.type
        )
    except ValueError as error:
        unread.failed(records.vault, str(error))
        return None
    try:
        stored = journal.read(path)
    except Exception as error:  # noqa: BLE001 -- history is not worth failing a listing over
        reason = _store_reason(error)
        unread.failed(records.vault, reason)
        # A refusal is about this path. Anything else, such as a timeout, is the
        # whole store, and the next read would wait it out again.
        if getattr(error, "category", None) != "authorization":
            unread.store_failed(records.vault, reason)
        return None
    if stored is None:
        return None
    moment = stored.data.get("reset_at") if isinstance(stored.data, dict) else None
    if (
        moment is None
        and isinstance(stored.data, dict)
        and set(stored.data) - {reset_record.POLICY_FLAGS} == {"account", "target"}
    ):
        # What an unseen reset of a SQL Server login writes before its change
        # (§6.3), with no reset finished since. Without the flags, it is what a
        # change that did not happen leaves: no reset to date, and nothing to
        # say. With them, a reset stopped part way, and the login's policy
        # may be off.
        if reset_record.POLICY_FLAGS in stored.data:
            unread.failed(
                records.vault,
                f"the record at {path!r} holds the login's CHECK_POLICY and "
                "CHECK_EXPIRATION from a reset that did not finish, so its policy may be "
                "off: reset it again, which sets them back",
            )
        return None
    if not isinstance(moment, str):
        unread.failed(records.vault, f"the record at {path!r} holds no `reset_at` string")
        return None
    return moment


def _describe_row(
    session: Any,
    name: str,
    target: ExpandedTarget,
    config: Config,
    *,
    journal: SecretStore | None = None,
    unread: _JournalFailures,
) -> account_list.Row:
    """One account: its state, the rule that admitted it, and what is worth saying.

    The rule is resolved through :func:`sopuli.account_list.rule_for` rather than
    carried from whichever one produced the name, because an account may be
    admitted by more than one -- and because that is where the
    two-rules-two-policies refusal lives. A listing that showed the first match
    would be where an operator formed the belief the mutating verb then refuses.

    **The name reported is the one the database gave back**, where there is one.
    ``02-oracle-privileges.md`` 4's rule about spellings is about statements, and
    nothing here issues one -- but a listing that showed the file's spelling for an
    enumerated account and the dictionary's for a predicate account would be showing
    two vocabularies in one column, the same fault as the duplicate rows
    :func:`_declared_names` folds. Where the account does not exist, the file's
    spelling is all there is, and it is what the reader needs to go and look for.
    """
    state = session.describe_user(name)
    profile = state.profile if state is not None else None
    roles = tuple(state.roles) if state is not None and state.roles else ()
    admitted = account_list.rule_for(config, name, target.name, profile=profile, roles=roles)

    notices: list[account_list.Notice] = []
    # A predicate can admit an account a mutating verb would refuse, and the
    # commonest case is not hypothetical: creating a role grants it to the
    # creator, so `role: ACME_DEV_TEAM` admits whoever ran the CREATE ROLE --
    # measured on the tier-1 stack, where it turned out to be `SYSTEM`. Guardrail
    # 2 would refuse that at plan time, and a listing that showed it with nothing
    # said would be overstating the whitelist it exists to let somebody review.
    if state is not None and state.vendor_maintained:
        notices.append(
            account_list.Notice(
                ADMITTED_VENDOR_ACCOUNT,
                "the database reports this account as its own, so a mutating verb refuses "
                "it at plan time (guardrail 2) -- a predicate can admit an account no reset "
                "will touch, and creating a role grants it to the creator",
            )
        )
    # The other guardrails, by the review the verbs run (#1207): a `role:`
    # predicate can admit a member of `DBA`, a superuser, or the tool's own
    # account.
    refused = (
        account_list.guardrail_refusal(
            state, admitted=admitted is not None, target_type=target.target.type
        )
        if state is not None
        else None
    )
    if refused is not None:
        notices.append(account_list.Notice(ADMITTED_REFUSED_ACCOUNT, refused))
    owner = account_list.cross_declared(config, name, same=account_matcher(target.target.type))
    if owner is not None:
        notices.append(
            account_list.Notice(
                ADMITTED_CROSS_DECLARED,
                f"also declared by {owner}: the whitelist is ambiguous about which guarantee "
                f"applies, and only a predicate can reach this -- an enumerated name is "
                f"refused when the file loads",
            )
        )

    return account_list.Row(
        account=state.name if state is not None else name,
        target=target.name,
        rule=admitted,
        # The lock and the date are shown after the guardrails ran on what
        # `describe_user` gave, so the notices say what a verb would do, and a
        # verb does not read the view (#1491, #1500).
        state=_with_view_state(session, state),
        reset_at=_reset_at(journal, config, target, name, unread=unread),
        notices=tuple(notices),
        product=target.target.type,
    )


def _with_view_state(session: Any, state: UserState | None) -> UserState | None:
    """``state``, locked where MariaDB's optional view says so (#1491), with
    the time of the last change from the view (:func:`_with_view_date`,
    #1500). Only a :class:`~sopuli.driver.survey.StateView` has one."""
    dated = _with_view_date(session, state)
    if dated is None or not isinstance(session, StateView):
        return dated
    return session.report_lock(dated)


def _undescribed_row(
    target: ExpandedTarget, name: str, rule: PersonalAccountRule, error: Error
) -> account_list.Row:
    """An account ``rule`` named and the driver could not describe: ``ERROR``,
    with the error, as :func:`_unreachable_row` reports a target. The rule is
    kept, so ``declared_by`` says what named it."""
    return account_list.Row(
        account=name,
        target=target.name,
        rule=rule,
        state=None,
        unreachable=error,
        product=target.target.type,
    )


def _unreachable_row(target: ExpandedTarget, error: Error) -> account_list.Row:
    """A target that could not be answered, reported as a row rather than a failure.

    **`ERROR`, never `ACCOUNT_MISSING`**, and the row carries the error object.
    Inferring `state` from "no `UserState`" would render a down or unauthenticated
    target as *this account does not exist* -- a connectivity failure reported as a
    fact about an estate, with nothing in `results[]` to tell the two apart.
    `account suspend` draws the same distinction.
    """
    return account_list.Row(
        account=account_list.ABSENT,
        target=target.name,
        rule=None,
        state=None,
        unreachable=error,
    )


@cli.group("lock")
def lock_group() -> None:
    """Show the advisory locks, and break one."""


@lock_group.command("status")
@select_option
@global_options
def lock_status(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    run: Invocation,
) -> str:
    """Show which secret paths are locked, and by whom.

    A mutating run that cannot get a lock prints the holder and exits 7. This
    command shows the same facts to anyone else, without competing for the
    lock: what is held, by whom, since when, and whether the lock has expired.

    It takes no lock itself, and neither do `creds check`, `creds status` or
    any `--dry-run`. A survey that runs every hour and took locks would block
    the rotations it reports on.

    It opens a connection. `config show`, `target list` and `policy sample`
    connect to nothing, but this command logs in to every store its selection
    uses and reads from it. Nothing it reads is a secret: a lock record holds
    an identity, a command and two timestamps, never a password. Use the
    selectors to keep the survey to the part of the estate you mean.

    It reports every secret path the configuration binds an account to, once
    per lock key. Two accounts that share one secret document are one row,
    just as they are one lock during a rotation.

    It also lists each store's lock prefix, and reports a record at a path the
    configuration does not declare with `declared: false`. Such a record comes
    from an application that was renamed or removed, or from another config's
    estate on the same mount. Nobody else can see it, and nobody can clear a
    lock they cannot see. Reading it does not break the rule that the tool
    touches only what the config declares, because this command changes
    nothing. A store that cannot list is named in a warning, not refused, so
    the survey works on every backend.

    It also lists the locks that `account reset-password` takes, under the
    prefix that `reset_records:` declares. No binding declares those keys,
    because an account matched by a profile or role rule has no name until a
    database is asked, and this command asks none. It reports what it finds
    there as part of this estate, with `declared_by: reset_records`. It opens
    that store because `reset_records:` declares it, so a configuration with
    no `applications:` still gets a survey.

    The selectors do not narrow that prefix. A record path spells its target,
    so a filter would have to trust the spelling, and a record whose target
    matches nothing declared is the one most worth seeing. So the selectors
    choose which bindings are surveyed, and the prefix is always surveyed
    whole.

    The command exits 0 whenever it could look. A held lock is a finding, not
    a failure: exit 7 means "this run could not go ahead", and this run had
    nothing to do. A store that could not be listed is not a failure either;
    the warning says how much of the estate the answer covers.
    """
    document = run.document

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    paths = run.sources
    config = run.config
    # Both estates: the filtered one decides what is surveyed and which stores
    # are opened, and the whole one decides what counts as *declared*. A path
    # `--select` excluded is still one this configuration declares, and reporting
    # it as a leftover because this run was not looking at it would be alarming
    # and wrong.
    #
    # `resolvable_locks` for the membership pass and `declared_locks` for the one
    # this command acts on. The unfiltered pass is used only to decide whether a
    # discovered record is `declared: false`, and a binding whose store is
    # unknown can match no discovered path -- so refusing over one would make
    # `--select` fail on an account in an application the run was never going to
    # survey.
    #
    # Both estates are completed from a profile's `vault:` and SOPULI_VAULT
    # first (C15), because a rotation run under them takes its lock in
    # that store. The membership pass completes without refusing, as the
    # promotion gate does: a SOPULI_VAULT naming an undeclared store is wrong
    # only for a binding this run surveys, and the narrowed estate refuses that.
    everything = resolvable_locks(_declared_estate(config))
    keys = declared_locks(
        binding_stores.complete(filter_estate(config, selection), env=os.environ, estate=config)
    )
    # UC-2's locks are keyed on the reset record's path, which no binding
    # produces. The prefix is declared and the keys under it are not enumerable
    # offline -- a predicate-declared personal account has no name until a
    # database is asked -- so the region is *listed* rather than expanded, and
    # the store has to be opened for that to happen even when no binding names
    # it. Otherwise a UC-2-only configuration would open no store at all and
    # report an empty estate while a reset holds a lock.
    region = reset_region(config)
    wanted = {key.store for key in keys}
    if region is not None:
        wanted.add(region.store)

    stores = _stores_for(wanted, config, run=run)
    leftovers = discover_locks(everything, stores=stores)
    states = survey(
        acquisition_order([*keys, *leftovers.keys]),
        stores=stores,
        declared=set(everything),
        region=region,
    )
    mode = mode_of(stores)

    narrowed = [
        *unlistable_stores(leftovers.unlistable),
        *unaddressable_lock_paths(leftovers.skipped),
    ]
    document.diagnostics.extend(narrowed)
    document.selection = selection.as_json() or None
    document.lock = build_status_section(states, mode=mode)
    document.finish(
        ExitCode.SUCCESS,
        # `ok` is every path that was looked at, because looking succeeded. A
        # held lock is not a failed path -- `failed` here would put a red number
        # in front of a colleague doing their job. Discovered paths count too:
        # they were examined, and `summary.total` is what was examined.
        Summary(total=len(states), ok=len(states), changed=0, failed=0),
    )
    return render_status(
        paths,
        states,
        match=selection.select,
        mode=mode,
        region=region is not None,
        warnings=[diagnostic.message for diagnostic in narrowed],
    )


@lock_group.command("break")
@click.argument("lock", metavar="VAULT:PATH")
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Required where nothing can be asked.",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Break a lock that has not expired. Its holder is probably working.",
)
@global_options
def lock_break(
    lock: str,
    confirm: bool,
    force: bool,
    run: Invocation,
) -> str:
    """Take a lock from whoever holds it, and fence them out.

    A run that was killed leaves its lock record behind. The lock expires, but
    until it does, nothing else can rotate that credential, and a record with
    no readable expiry never expires. This command clears such a lock on
    purpose. `lock status` and exit 7 point to it.

    VAULT:PATH is spelled as exit 7, the `lock.*` events and the first column
    of `lock status` print it, so you can paste it from any of them.

    The command never deletes the record. It writes a `released` record over
    the held one, as a compare-and-set against the version it read. A KV v2
    delete leaves the metadata behind, and a later first lock could then never
    compare-and-set against version 0. The version number is the fence, so a
    delete would break every future lock on the path.

    The write raises the version, so the run that held the lock fails its next
    fence check and stops before its next `ALTER USER`. That is what makes it
    safe to break a lock. For the same reason, the tool refuses a store that
    cannot fence, and a store declared `locking: advisory-only`, whatever it
    supports. Without a fence, nothing would stop the run whose lock was
    taken, and two runs could set different passwords on different targets.

    An expired lock needs confirmation. A lock that has not expired needs
    `--force` as well, because its holder is probably someone working, and the
    better answer is usually to talk to them. Without `--force` the command
    exits 7 and names the holder, in the same words a rotation would use.

    The command is a mutation, so `--dry-run` prints the plan and writes
    nothing, and `safety.readonly` refuses it. If there is nothing to break, a
    path with no record or one already released, it exits 0 and changes
    nothing, so running it twice is safe.

    It acts on the lock named, whether or not this configuration declares a
    binding for it, because a leftover at a path the file no longer names is
    the record nobody else can clear. It writes only under the store's lock
    prefix, in a store that `vaults:` declares, and never touches the secret
    the lock protects.
    """
    document = run.document

    try:
        key = parse_lock_key(lock)
    except ValueError as exc:
        # A malformed argument is exit 2 with no document (J7): argv did not
        # resolve to a valid request, and nothing about any file is wrong.
        raise click.UsageError(str(exc)) from exc

    # No `estate=`, and that is a decision rather than an oversight (decision #424).
    # `01-configuration.md` §3a records it; the short form is that this verb
    # addresses a **vault document** by path and takes no selector at all, so there
    # is no estate for a target's or a group's block to arrive from -- and gating it
    # here would guard nothing, because every verb that would use this lock to
    # change that target is already refused by the same block. `defaults` and a
    # profile still refuse it.
    refuse_if_readonly(run.resolved, action=f"breaking the lock on {key}")

    paths = run.sources
    config = run.config
    entry = _lockable_store(key, config, run=run)
    # Invariant 4: the capability is asked about before the record is read, so a
    # store that can never serve this command says so rather than looking as
    # though this particular lock could not be taken.
    check_fenceable(key, entry)
    mode = mode_of({key.store: entry.store})

    try:
        state = survey([key], stores={key.store: entry.store})[0]
        outcome = plan_break(state, force=force)

        if isinstance(outcome, Nothing) or run.dry_run:
            return _report_plan(run, outcome, paths=paths, mode=mode)

        _confirm_break(outcome, paths=paths, mode=mode, confirmed=confirm, run=run)
        new_version = break_lock(outcome, entry.store)
    except LockDeniedError as exc:
        # The same `denied` object a rotation would emit, for the same reason:
        # the question at exit 7 is who that is, and it must not depend on which
        # command was asking.
        document.lock = build_denied_section(exc, mode=mode)
        raise

    document.diagnostics.extend(
        lock_broken(outcome.key, outcome.record, expired=outcome.state.expired)
    )
    document.lock = build_break_section(outcome, mode=mode, applied=True, new_version=new_version)
    document.finish(ExitCode.SUCCESS, Summary(total=1, ok=1, changed=1, failed=0))
    return render_break(paths, outcome, mode=mode, applied=True, new_version=new_version)


def _report_plan(run: Invocation, outcome: Outcome, *, paths: Sequence[Path], mode: str) -> str:
    """Finish a run that wrote nothing — a dry run, or nothing to break.

    One function for both because the document is the same shape either way, and
    that is the point of `applied` living inside the entry: a consumer diffing a
    dry run against the run that followed compares like with like. What differs
    is `summary.changed`, which is 0 in both cases and for the same reason —
    nothing happened.

    Invariant 9 falls out here rather than being arranged: the second `lock
    break` on a path finds the record it wrote the first time, which is not a
    claim, and reports `changed: false` without writing again.
    """
    document = run.document
    if isinstance(outcome, Nothing):
        # The text says this on its last line; a consumer reading the document
        # gets an empty `broken` and would otherwise have to infer why.
        document.diagnostics.append(Diagnostic(level="info", message=_nothing_to_break(outcome)))
    document.lock = build_break_section(outcome, mode=mode, applied=False)
    document.finish(ExitCode.SUCCESS, Summary(total=1, ok=1, changed=0, failed=0))
    return render_break(paths, outcome, mode=mode, applied=False, dry_run=run.dry_run)


def _nothing_to_break(outcome: Nothing) -> str:
    return f"nothing to break at {outcome.key}: the path has no held record"


def _confirm_break(
    outcome: Take, *, paths: Sequence[Path], mode: str, confirmed: bool, run: Invocation
) -> None:
    """Print the plan and ask, unless somebody already answered.

    Invariant 8's "prints a plan first", and the plan goes to **stderr**: under
    `--output json` stdout carries the run document and nothing else may touch
    it, and a prompt that appeared only in text mode would be a confirmation
    somebody could skip by asking for JSON.

    **Where nothing can be asked, this refuses rather than proceeding.** That is
    the ratchet reading of P5's `--confirm`: the flag says *I have already
    decided*, and a closed stdin is not somebody deciding. Exit 8 with a message
    naming the flag is more use than a prompt that reads EOF and aborts, which is
    what click would otherwise do — the operator would learn that it stopped and
    not what to type instead.
    """
    if confirmed:
        return
    _refuse_if_profile_unattended(run, action="breaking a lock")
    if not _can_prompt():
        raise RefusedError(
            "breaking a lock needs confirmation, and there is nobody here to ask",
            hint=(
                "pass --confirm to answer in advance, or --dry-run to see the plan "
                "without touching anything"
            ),
        )
    _echo_err(render_break(paths, outcome, mode=mode, applied=False), run=run)
    # This prompt has no plan, so `_show_plan` does not print the warnings. W051
    # can say the lock is in another vault, which the answer depends on.
    show_warnings(run)
    _confirm(
        f"take this lock from {describe_holder(outcome.record)}?",
        abort=True,
        err=True,
    )


@cli.group("vault")
def vault_group() -> None:
    """Look at what the stores hold beyond what the config declares."""


@vault_group.command("orphans")
@click.option(
    "--vault",
    "vaults",
    multiple=True,
    metavar="NAME",
    help="Survey only this entry in `vaults:`. Repeat to add more.",
)
@click.option(
    "--prefix",
    "prefix",
    default=None,
    metavar="PATH",
    help="Survey only the secret paths under PATH, and their lock records.",
)
@global_options
def vault_orphans(vaults: tuple[str, ...], prefix: str | None, run: Invocation) -> str:
    """List vault records this tool wrote that no binding declares.

    When an application moves to a new secret path, its old document and that
    document's lock record stay behind. This command lists both kinds, in
    every store that `vaults:` declares, and prints the command that deletes
    each one. It deletes nothing itself.

    It surveys every store, not only the ones a binding names, because a
    store the config no longer uses is where old records are most likely to
    be. A record may belong to another config that shares the mount, which is
    why the command leaves the delete to you.

    The command exits 0 whenever it could look, as `lock status` does: an
    orphan is a finding, not a failure. It exits 5 when no store can list, and
    1 when every store that can list failed to.

    It opens every store in `vaults:`, so a store it cannot log in to fails
    the run, as on `lock status`. A store with token auth is not contacted
    until the listing, so if it does not answer, warning SOPULI-W056 names it.
    A store with any other auth method logs in when it is opened. A survey
    that left out a declared store would report that store as clean.

    `--vault NAME` leaves stores out: the command opens only the named
    entries, and the summary and `orphans.listed` say which it read. When two
    entries name the same store, the command opens it through the one named
    first, so it logs in the way you chose. A path that a binding names still
    counts as declared in every store, including a selected one.

    `--prefix PATH` lists only the secret paths under PATH, and the lock
    records under `locks/PATH`, in each store it surveys. The other documents
    on a shared mount are neither listed nor read. PATH is a folder: a
    document at exactly PATH is not under it. The summary and `orphans.prefix`
    name the prefix, so "no orphans" is not read as a statement about the
    whole store.
    """
    document = run.document
    config = run.config
    refuse_unknown_vaults(config, vaults)
    under: str | None = None
    if prefix is not None:
        try:
            under = survey_prefix(prefix)
        except ValueError as error:
            # Exit 2 with no document (J7), as a malformed `lock break` key is.
            raise click.UsageError(str(error)) from error
    # The selectors as given (03 §invocation.selection), omitted when unused.
    selection: dict[str, Any] = {}
    if vaults:
        selection["vaults"] = list(vaults)
    if prefix is not None:
        selection["prefix"] = prefix
    document.selection = selection or None
    # Entries that name one store are surveyed once: under the first name by
    # default, and through the first entry named for it under --vault.
    names = orphan_aliases(config.vaults)
    through: dict[str, str] = {}
    if vaults:
        for name in vaults:
            through.setdefault(names[name], name)
    else:
        through = {store: store for store in names.values()}
    region = reset_region(config)
    if region is not None:
        store = names.get(region.store, region.store)
        region = replace(region, store=through.get(store, store))
        if (
            under is not None
            and region.store in through.values()
            and (under == region.prefix or region.covers(LockKey(store=region.store, path=under)))
        ):
            # Every path there would be skipped, and the run would read as a
            # clean survey of it.
            raise click.UsageError(
                f"--prefix {prefix!r} is under the `reset_records:` prefix "
                f"{region.prefix!r}, whose records vault orphans leaves out"
            )
    stores = _stores_for(set(through.values()), config, run=run)
    # Every binding's path, declared in every store: `sopuli.orphans` says why.
    declared = orphans_declared_by(config.bindings)
    # `sopuli.orphans` says what counts as this tool's record.
    found = find_orphans(declared, stores=stores, region=region, prefix=under)
    deletes = orphan_commands(found, config.vaults)

    narrowed = [
        *unlistable_for_orphans(found.unlistable),
        *unaddressable_lock_paths(found.skipped),
        *unread_for_orphans(found.unread),
    ]
    document.diagnostics.extend(narrowed)
    document.orphans = build_orphans_section(found, deletes)
    count = len(found.orphans)
    exit_code = ExitCode.SUCCESS
    if stores and not found.listed:
        # Every store failed its listing, so the run looked nowhere (#1018).
        # `find` has already raised when none could list at all (exit 5). With
        # nothing listed, every unread entry is a failed listing.
        failed = sorted({unread.store for unread in found.unread})
        document.error = Error(
            category="vault",
            message=f"no store this run surveys could be listed: {', '.join(failed)}",
            hint="each store's warning gives its reason",
        )
        exit_code = ExitCode.FAILURE
    document.finish(exit_code, Summary(total=count, ok=count, changed=0, failed=0))
    return render_orphans(
        run.sources,
        found,
        deletes,
        warnings=[diagnostic.message for diagnostic in narrowed],
    )


def _confirm_environments(
    plan: Any, run: Invocation, *, action: str, confirmed: bool, noun: str
) -> None:
    """P5's environment gate: ask before mutating anything in a listed environment.

    ``safety.confirm_environments`` is parsed and ratcheted as a union across
    layers, and this is its consumer. A setting that nothing read would look like
    protection and not be, which is worse than the setting not existing. It is the
    only one of the three triggers P5 asked for that exists: a built-in `prod`, and
    a blast radius over `max_targets`, were **declined** rather than left for later
    (decision D10). A target marked `environment: prod` that no layer listed is not
    prompted for, by design. `creds rotate` and `lock break` confirm every time,
    which is a separate rule, and a profile's `confirm: false` makes this gate
    refuse rather than ask.

    **The flag satisfies the setting**, rather than being a separate gate that
    also has to pass. P5 says every mutating command supports ``--confirm``, and
    the setting says these environments are not entered *without an explicit yes*;
    ``--confirm`` is that yes given in advance. So what the setting configures is
    "make this verb need a yes here", which is coherent, cheap, and leaves a
    scheduler one flag to add rather than an environment list to keep in step with
    its config.

    **A `--dry-run` is never gated**, which is the opposite of what
    :func:`~sopuli.safety.refuse_if_readonly` does and is right for the opposite
    reason. `readonly` is about whether the verb is available at all; this is
    about assent, and a preview is how somebody decides what to assent *to*.
    Prompting before showing the plan would be asking for a yes to a question the
    operator is running the command to see.

    **`--force` does not satisfy it, and is not consulted here.**
    `00-principles.md` P3 settles that `--force` overrides the *account*
    guardrails of `02-oracle-privileges.md` §4 and never a safety setting -- it is
    not a setting, has no layer to arrive on, and so has nothing to relax
    (invariant 10).

    The plan goes to **stderr**, as `lock break`'s does: under ``--output json``
    stdout carries the run document and nothing else may touch it, and a prompt
    that appeared only in text mode would be a confirmation somebody could skip by
    asking for JSON.
    """
    demand = _refuse_unconfirmable(plan, run, action=action, confirmed=confirmed, noun=noun)
    _ask_environments(plan, run, demand, action=action, noun=noun)


def _ask_environments(
    plan: Any,
    run: Invocation,
    demand: Confirmation | None,
    *,
    action: str,
    noun: str,
    secret_column: bool = True,
) -> None:
    """The question half of :func:`_confirm_environments`, for ``demand`` as
    :func:`_refuse_unconfirmable` returned it. Nothing is asked where it is
    ``None``."""
    if demand is None:
        return
    question = f"{action} in `{demand.named}`?"
    # As `rotate`'s gate does: only where somebody is actually asked.
    run.emitter().event(run.document, "confirmation.required", data={"prompt": question})
    _show_plan(plan, run, noun=noun, secret_column=secret_column)
    _confirm(question, abort=True, err=True)


def _refuse_unconfirmable(
    plan: Any,
    run: Invocation,
    *,
    action: str,
    confirmed: bool,
    noun: str,
    show: bool = True,
    secret_column: bool = True,
) -> Confirmation | None:
    """The half of :func:`_confirm_environments` that needs no connection.

    Refuses a run that the gate would ask and nobody can answer: a profile with
    `confirm: false`, or no terminal. Returns what the gate would ask about, or
    ``None`` where it would not ask. A verb that runs plan-time logins before
    its question calls this before them, and :func:`_ask_environments` after
    them (#1214), so an unattended run that is going to be refused does not log
    in first. Where it will ask, the plan is printed now, before those logins:
    a target with `auth: prompt` asks for a password at its login, and the
    operator sees the plan first (invariant 8). A verb whose plan is complete
    only after its stores are read passes ``show=False`` and prints the plan
    itself, after the read and before its first target login (#1261).
    """
    if run.dry_run:
        return None
    demand = confirmation_demanded(run.resolved, plan.blast_radius)
    if demand is None or confirmed:
        return None
    _refuse_if_profile_unattended(run, action=action)
    if not _can_prompt():
        refuse_unconfirmed(demand, action=action, targets=plan.blast_radius.targets)
    if show:
        _show_plan(plan, run, noun=noun, secret_column=secret_column)
    return demand


def _record_plan(
    plan: Any,
    run: Invocation,
    *,
    noun: str,
    confirmation_required: bool,
    secret_column: bool = True,
) -> None:
    """Put a mutating verb's plan on the run document, as JSON and as text (#863).

    One call for both, so a verb cannot set the one and forget the other. The
    text is for invariant 8. A verb's plan is the first thing in the output it
    returns, and that output is printed when the verb finishes. If the verb
    raises part way, the command handler prints the text to stderr instead, so
    the operator still sees what the run had been about to touch
    (:func:`sopuli.invocation._show_unfinished_plan`). The prompts print the
    same text (:func:`_show_plan`). ``secret_column=False`` is for a verb with
    no secret, as :func:`~sopuli.output.plan_view.render_plan` says.
    """
    run.document.plan = plan.as_json(confirmation_required=confirmation_required)
    run.document.plan_text = render_plan(plan, noun=noun, secret_column=secret_column)


def _record_account_plan(plan: Any, run: Invocation) -> None:
    """:func:`_record_plan` for an `account` verb that changes an account.

    Its units come from ``build_for_accounts`` and address no vault document,
    so the plan has no SECRET column (#1685).
    """
    _record_plan(
        plan,
        run,
        noun="account",
        confirmation_required=_asks_environments(plan, run),
        secret_column=False,
    )


def _account_plan_text(plan: Any) -> str:
    """The text of an `account` verb's plan, as :func:`_record_account_plan` keeps it."""
    return render_plan(plan, noun="account", secret_column=False)


def _show_plan(plan: Any, run: Invocation, *, noun: str, secret_column: bool = True) -> None:
    """Print the plan to stderr before a prompt, once per run (#863).

    A run can have two gates, a rollback's and `safety.confirm_environments`,
    and the operator needs the plan before the first of them, not twice. The
    text :func:`_record_plan` kept is printed, so the prompt and a failure show
    the same plan; ``noun`` and ``secret_column`` render it only for a verb that
    recorded none, and a verb that passes one to :func:`_record_plan` passes the
    same here.

    The config's warnings follow the plan (#897), because W051 can say the run
    is about to write to another vault, and the answer is given before the
    text that would carry them is printed.
    """
    if run.document.plan_shown:
        return
    _echo_err(
        run.document.plan_text or render_plan(plan, noun=noun, secret_column=secret_column),
        run=run,
    )
    run.document.plan_shown = True
    show_warnings(run)


def _asks_environments(plan: Any, run: Invocation) -> bool:
    """Whether :func:`_confirm_environments` asks a real run of ``plan``.

    The run document's `plan.confirmation_required` for a verb whose only gate is
    that one. It asks the same question with the same arguments, and ignores
    `--dry-run` and `--confirm`, because the field describes the plan and not how
    the gate was answered.
    """
    return confirmation_demanded(run.resolved, plan.blast_radius) is not None


#: What a `readonly` refusal of an `account` verb offers to read instead.
_ACCOUNT_READS = "read instead with `sopuli account list`"


def _with_estate_safety(
    run: Invocation, config: Config, *, every_target: bool = False
) -> Invocation:
    """``run`` with the ``safety:`` blocks of the estate it selected merged in.

    P3's layer 4 for the safety settings (decision #424). Without it, a
    ``readonly: true`` on a target would refuse no mutation, a ``max_targets`` on
    one would bound no run, and a ``confirm_environments`` on one would ask
    nobody anything. :func:`~sopuli.safety.for_estate` is the merge and
    :mod:`sopuli.settings.sources` decides what contributes; this is only where
    the answer is put back so that every gate downstream reads it.

    Called once per verb, after every selector has narrowed ``config`` and before
    the plan is built -- which is invariant 4's requirement rather than a
    convenience. A readonly target discovered while the estate is being walked is
    exactly the generic mid-execution failure that invariant forbids.

    A new :class:`~sopuli.invocation.Invocation` rather than a mutation, because
    it is frozen, and it keeps the same run document: the object is shared, so
    everything a verb has already written to it stays written.

    ``every_target`` counts every selected target as reached, for a verb that
    binds no account: `sql run --write` and the `account` verbs, whose account
    the command line names (:func:`~sopuli.settings.sources.reached_targets`).
    """
    return replace(run, resolved=for_estate(run.resolved, config, every_target=every_target))


def _refuse_if_profile_unattended(run: Invocation, *, action: str, hint: str | None = None) -> None:
    """Refuse a gated run whose profile says nobody can answer (decision #610).

    A profile's `confirm: false` declares the run unattended, so a gate that
    would prompt refuses instead, with exit 8 -- `00-principles.md` P5. It is
    asked before :func:`_can_prompt`, because a profile written for a scheduler
    must refuse the same way when somebody happens to run it at a terminal.
    Each caller asks it only where `--confirm` has not already answered.
    """
    answer = run.resolved.get("confirm")
    if answer is None or answer.value is not False:
        return
    raise RefusedError(
        f"{action} needs confirmation, and the active profile says nobody is here to answer",
        hint=hint
        or (
            f"`confirm: false` is set at {answer.location} -- pass --confirm to answer "
            "in advance, or --dry-run to see the plan without touching anything"
        ),
    )


def _can_prompt() -> bool:
    """Whether there is somebody at a terminal to answer.

    A run is unattended when nobody could have been asked, which is what
    `invocation.actor.unattended` already says in the document
    (`01-configuration.md` §5). A profile's `confirm: false` says the same in
    writing, and :func:`_refuse_if_profile_unattended` asks it first.

    Asks :func:`~sopuli.output.tty.is_a_terminal` rather than `isatty()`
    directly. The bare call raises `ValueError` on a closed or detached stdin, and
    that is exactly the run this question is being asked about: a scheduler or a
    service manager hands a command no stdin at all. Raising there would replace
    a clean refusal naming the environment with a traceback from inside the code
    that was trying to find out whether anyone was watching. Both answers refuse
    the unconfirmed run -- the difference is which one the operator can act on.
    """
    return is_a_terminal(sys.stdin)


def _lockable_store(key: LockKey, config: Config, *, run: Invocation) -> LockableStore:
    """The one store this lock lives in, and whether a lock in it can be fenced.

    `locking` is carried alongside the client rather than re-read, for the reason
    :class:`~sopuli.lock.manager.LockableStore` gives: a command must not be able
    to disagree with what `config show` displayed about the same store.
    """
    store = _stores_for({key.store}, config, run=run)[key.store]
    locking = next(vault.locking for vault in config.vaults if vault.name == key.store)
    return LockableStore(store=store, locking=locking)


def _stores_for(names: set[str], config: Config, *, run: Invocation) -> Mapping[str, SecretStore]:
    """Open every store a survey needs, and only those.

    One connection per store rather than one per path: a store is a client, and
    an estate with forty paths in one vault should authenticate once.

    The run's own client map (:attr:`Invocation.stores`) is what makes that
    sentence true **across** the calls as well as within one. This function is
    called several times in a run -- for the lock stores, for the binding
    stores, and for an admin credential's. Without the map, a config whose
    admin ref and application documents live in one vault would authenticate
    to it twice. A name already opened is reused and only the rest are dialled.

    Every client here is built the same way, from the ``vaults:`` entry and the
    run's token file, so a same-named one is not merely similar but identical in
    construction -- which is what makes reuse safe rather than merely cheap.
    Nothing closes a store, so a shared client has no lifecycle to get wrong.

    The run's token file is ``--vault-token-file``'s path, forwarded as a
    location: it reaches ``method: token`` stores and is read there, on §3a's
    chain, so this is how a command line authenticates a store without a
    variable or a file in a fixed place (decision C16).

    A ``file`` store, once opened, puts ``SOPULI-W070`` on the run (#1415,
    decision 5): it is for development and CI, not for production.

    The names are resolved against `vaults:` with the same `dangling` message
    every other name in the file gets. `references.py` has already checked them,
    so this is unreachable through a config file -- and it is here anyway,
    because the alternative when it ever *is* reachable is a `KeyError` naming a
    dictionary.
    """
    declared = {vault.name: vault for vault in config.vaults}
    for name in sorted(names):
        dangling(name, set(declared), noun="vault", section="vaults", at=ROOT.key("vaults"))
    # The name is checked above before the cache is consulted, so a dangling one
    # is refused whether or not some earlier call in this run happened to open a
    # store of that name -- the message is about the file, not about this cache.
    opened = run.stores
    for name in sorted(names):
        if name not in opened:
            opened[name] = connect(declared[name], env=os.environ, token_file=run.vault_token_file)
            _warn_if_file_store(declared[name], run)
    return {name: opened[name] for name in sorted(names)}


def _warn_if_file_store(vault: Vault, run: Invocation) -> None:
    """``SOPULI-W070`` for a ``file`` store this run has just opened.

    Called once per store: `_stores_for` calls it only when it opens a store
    the run has not opened, and `doctor` once for each store its survey opened.
    """
    if vault.type == "file":
        run.document.warn_in_text(file_store_in_use(vault.name))


def _staged_stores(stores: Mapping[str, SecretStore], run: Invocation) -> Mapping[str, SecretStore]:
    """``stores`` as the UC-1 verbs read and write them (#1134).

    A store that keeps stages as its own versions is seen through the
    native-staging adapter, so a one-credential document reads with
    ``pending``, ``previous`` and the stamps where every verb looks for them.
    Which documents are native is decided from every binding the file declares,
    not the run's selection (:func:`~sopuli.config.sharing.native_layouts`),
    completed as the promotion gate completes them, which never refuses.
    """
    everything = _declared_estate(run.config)
    unsure = unsure_layouts(everything.bindings, everything.vaults)
    return native_staged(
        stores,
        native_layouts(everything.bindings, everything.vaults, unsure=unsure),
        by=_rotated_by(),
        now=utc_now,
        unsure=unsure,
    )


def _plan_version_limits(
    keys: Iterable[LockKey],
    stores: Mapping[str, SecretStore],
    run: Invocation,
    *,
    adds: Callable[[LockKey], int],
    refuse: bool = False,
) -> None:
    """What a store that limits versions will do to each document, said before
    the lock (decision 7, #1159).

    ``adds`` is how many versions the verb may add to the document: a stage
    adds one, a promotion in payload fields adds one, and a native promotion
    adds none, since it moves a stage.

    **The guarantee is the store's.** Every version a ref in the file pins is
    passed to it (``protect``), and it refuses to delete one to make room, at
    the deletion, whatever this plan could see. What the plan adds is saying so
    early. With ``refuse``, it refuses, before anything is written:

    * a create on a name that a secret scheduled for deletion still holds
      (``oci-create-taken``);
    * the same for the document's lock record, which taking the lock creates.
      ``apply`` refuses this one too, since generate, rotate and apply each
      lock every document they plan (#1188);
    * writes to a full secret with too few DEPRECATED versions to delete;
    * writes that would delete a pinned version.

    ``creds generate`` refuses: it writes every document it plans exactly
    once. So does ``creds rotate``, whose count is of the due documents: it
    stages before its guardrail pass and changes the databases before it
    promotes, so a promotion the store refuses would leave it half done.
    ``apply`` warns: a narrowed run withholds its promotions (#406), so it may
    write fewer documents than it plans, and for it the last two are a
    ``SOPULI-W059`` saying the write will be refused, and the store refuses it.
    Otherwise a secret the writes would overfill is a ``SOPULI-W059`` naming
    the versions they may delete: "may", because a write that fails for
    another reason deletes nothing.
    """
    pins = _pinned(run)
    _protect(stores, pins)
    for key in keys:
        limited = _limits(stores.get(key.store))
        if limited is None:
            continue
        _refuse_held_lock_name(limited, key)
        added = adds(key)
        if added == 0 and not refuse:
            continue
        where = f"{key.store}:{key.path}"
        try:
            room = limited.room(key.path)
            held = room is None and refuse and limited.name_held(key.path)
        except StoreError:
            # A store that cannot be read here fails the write too, and says
            # why there; the plan says nothing it does not know.
            continue
        if held:
            raise StoreError(
                f"{where} would be created, and a secret of that name is scheduled for "
                f"deletion; the store keeps the name until it is deleted",
                hint="cancel the deletion to use that secret again, or name another one",
            )
        if room is None or added == 0:
            continue
        going = room.making_room_for(added, demoting=not _is_native(stores, key))
        path = normalise_path(key.path)
        pinned = [n for n in going or () if (key.store, path, n) in pins or (None, path, n) in pins]
        if going is None:
            problem: StoreError = StoreError(
                f"{where} holds {room.versions} versions, its store's limit is {room.limit}, "
                f"and too few of them are DEPRECATED to make room for {added} more without "
                f"breaking a rollback",
                hint="finish or discard the rotation in progress, then run again",
            )
        elif pinned:
            problem = PinnedVersionError(
                f"{where} is full, and making room would delete version "
                f"{', '.join(map(str, pinned))}, which a ref in the configuration pins with "
                f"{', '.join(f'`@version={n}`' for n in pinned)}",
                hint="pin a newer version, or remove the pin, then run again",
            )
        elif going:
            _warn_version(
                run,
                f"{where} holds {room.versions} versions, its store's limit is {room.limit}, "
                f"so this run's writes may delete version {', '.join(map(str, going))}, the "
                f"oldest DEPRECATED, to make room",
            )
            continue
        else:
            continue
        if refuse:
            raise problem
        _warn_version(run, f"{problem.message}, so the store will refuse that write")


def _refuse_held_lock_name(limited: VersionLimited, key: LockKey) -> None:
    """Refuse a document whose lock record taking the lock would create, where
    a secret scheduled for deletion holds that record's name (#1188).

    ``name_held`` is ``False`` where the record exists, since taking the lock
    then creates nothing.
    """
    path = lock_path(key)
    try:
        held = limited.name_held(path)
    except StoreError:
        # As for the secret: the acquisition fails too, and says why there.
        return
    if not held:
        return
    named = f" ({limited.native_name(path)})" if isinstance(limited, NativeNames) else ""
    raise StoreError(
        f"{key.store}:{path}{named}, the lock record for {key.store}:{key.path}, would be "
        f"created when this run takes the lock, and a secret of that name is scheduled for "
        f"deletion; the store keeps the name until it is deleted",
        hint=(
            "wait until the store deletes it, or cancel the deletion; a cancelled record "
            "comes back as it was, and `sopuli lock status` shows whether it is held"
        ),
    )


def _warn_version(run: Invocation, message: str) -> None:
    # Every verb's text prints it, a dry run's included; its own notes do not.
    run.document.warn_in_text(Diagnostic(level="warning", code=VERSION_PRUNED, message=message))


def _limits(store: SecretStore | None) -> VersionLimited | None:
    """The store under ``store`` that limits versions, or ``None``: the
    native-staging adapter is seen through, since it limits nothing itself."""
    inner = store.inner if isinstance(store, NativeStagedStore) else store
    return inner if isinstance(inner, VersionLimited) else None


def _protect(
    stores: Mapping[str, SecretStore], pins: Collection[tuple[str | None, str, int]]
) -> None:
    """Hand each pin to the store it may be in, which then never deletes it."""
    for name, store in stores.items():
        limited = _limits(store)
        if limited is None:
            continue
        for where, path, version in pins:
            if where is None or where == name:
                limited.protect(path, [version])


def _pinned(run: Invocation) -> set[tuple[str | None, str, int]]:
    """Every version a ref in the file pins, by store and normalised path.

    The applications' refs, and each target's admin ref, whose store is found
    as the run finds it (:func:`sopuli.admin.store_name`, the run's own layers
    included). A store that cannot be told is ``None``, which a pin holds on
    every store.
    """
    config = run.config
    pins = pinned_versions(_declared_estate(config).bindings)
    for expanded in config.expanded_targets:
        admin = expanded.target.admin
        ref = None if admin is None or admin.auth is None else admin.auth.secret
        if ref is None or ref.version is None:
            continue
        name: str | None = None
        with suppress(ConfigError):
            name = admin_store_name(expanded, ref, config=config, env=os.environ)
        pins.add((name, normalise_path(ref.path), ref.version))
    return pins


def _is_native(stores: Mapping[str, SecretStore], key: LockKey) -> bool:
    store = stores.get(key.store)
    return isinstance(store, NativeStagedStore) and store.is_native(key.path)


def _adding(
    stores: Mapping[str, SecretStore],
    *,
    stage: bool,
    promote: bool,
    writes: Collection[LockKey] | None = None,
) -> Callable[[LockKey], int]:
    """How many versions a verb that stages and/or promotes may add to a document.

    A stage adds one either way. A promotion adds one in payload fields, where
    it writes the document again, and none under native staging, where it
    moves a stage. ``writes`` narrows it to the documents the run will write,
    where the verb can tell before the lock; ``None`` is every one.
    """

    def adds(key: LockKey) -> int:
        if writes is not None and key not in writes:
            return 0
        return int(stage) + (0 if _is_native(stores, key) else int(promote))

    return adds


def _limited_documents(
    keys: Iterable[LockKey],
    stores: Mapping[str, SecretStore],
    *,
    read: Mapping[LockKey, Any] | None = None,
) -> dict[LockKey, Any]:
    """Each document on a store that limits versions, as read before the lock,
    for the plan to tell which of them the run will write (#1159).

    A document that cannot be read is left out: the plan then says nothing
    about it, and the run's own read fails and reports it. ``read`` is what the
    verb has already read before the lock, which is used rather than read twice.
    """
    found: dict[LockKey, Any] = {}
    for key in keys:
        store = stores.get(key.store)
        if store is None or _limits(store) is None:
            continue
        if read is not None and key in read:
            found[key] = read[key]
            continue
        with suppress(StoreError):
            found[key] = store.read(key.path)
    return found


@config_group.command("validate")
@global_options
def config_validate(
    run: Invocation,
) -> str:
    """Check the configuration and say nothing else.

    The command exits 9 if the configuration has an unknown key or breaks any
    other rule, because a typo in a credential tool must never be ignored. It
    names the first problem it finds; fix it and run the command again to find
    the next. A valid file exits 0, and the output says only which files were
    read, how much they declare, and any warnings, so the command suits a CI
    job.

    The tool's own loader does the check, not the published JSON schema. The
    schema checks structure only and leaves out the rules that relate one key
    to another, so it is a fast check for an editor. This command is the
    complete check.

    Like `config show`, it opens no connection to a vault or a database, so it
    is safe to run against a production config from a laptop.
    """
    # The boundary reads the file before this runs, maps a bad one to exit 9 and
    # emits the run document (J7). That matters most for this verb: a validator
    # that went silent under `--output json` when it had something to say would
    # not be one. It is also why the verb is thin: everything it checks has
    # already happened by the time it is called. `jsonschema` is a development
    # dependency and must not become a runtime one, which is one reason the
    # loader, not the schema, validates.
    document = run.document

    paths = run.sources
    config = run.config

    # A backend or driver this machine cannot serve warns here and **exits 0**
    # (ADR-006, E4): the config is valid, the install is incomplete, and the two
    # are different findings about different machines. These are the only
    # warnings in this command that the config layer did not make, because
    # making them means asking what is importable and the config layer asks
    # nothing outside the document (`04-testing.md` §4).
    #
    # The same survey and the same function `doctor` uses, at a different
    # level. `doctor` additionally *reports* the survey as a section, which is
    # E6 and its alone -- this command answers "is my file good", and a table of
    # every registry entry would bury the answer.
    warnings = install_diagnostics(install_survey(config), level="warning")
    document.diagnostics.extend(warnings)
    document.warnings_text.extend(warning.message for warning in warnings)
    targets = len(config.expanded_targets)
    document.finish(
        ExitCode.SUCCESS,
        Summary(total=targets, ok=targets, changed=0, failed=0),
    )
    return render_validation(paths, config, warnings=len(document.warnings_text))


@config_group.command("compose")
@click.argument("path", type=click.Path(path_type=Path, dir_okay=False))
@click.option(
    "--dry-run",
    "preview",
    is_flag=True,
    default=False,
    help="Print the file and write nothing.",
)
@click.pass_obj
def config_compose(options: GlobalOptions | None, path: Path, preview: bool) -> None:
    """Write a first config by answering questions.

    The command asks about one database product: its targets and how the
    tool logs in to each, then whether the file should manage application
    passwords and whether `sql run` should be set up. For application
    passwords it asks where they live: a HashiCorp or OCI vault, or, with no
    vault and no `prod` target, a local file store. Each answer is checked
    as you give it, and one the tool would refuse is asked again.

    No password is asked for. A login names where its password comes from:
    an environment variable, the OS keyring, a prompt at each run, or an
    Oracle wallet. The command opens no connection.

    The file is written to PATH, readable only by you, with comments that
    explain each section. PATH must not exist: the command never overwrites
    a file. At the end it offers to run `doctor` with the new file, and exits
    with doctor's exit code if you accept. `--dry-run` prints the file and
    writes nothing, so PATH may then exist.

    The command needs a terminal. It is not a run: it has no JSON output and
    reads no configuration, so it refuses the global options written before
    it, `--output` among them, except `--color`. `SOPULI_DRY_RUN` and a
    profile's dry run do not apply to it: they guard changes to accounts and
    stores, and this command only creates a new file of its own.
    """
    # Not a run, as `about` is not (03-json-output.md, "outside the rule"): it
    # asks questions, so it has no `--output json` form, and a `command` enum
    # value that no document carries is a branch a consumer could never reach.
    # So no `global_options` and no `Invocation`. `--dry-run` is the verb's
    # own flag, bound to `preview` so it is not mistaken for the global one.
    given = options or GlobalOptions()
    check_vault_token(given, GlobalOptions())
    if written := about_refusals(given):
        raise click.UsageError(
            f"{', '.join(written)} cannot be honoured by `config compose`, which is "
            "not a run:\n"
            "       it asks questions and writes one new file: no configuration, no "
            "settings, no machine-readable form"
        )
    path = path.absolute()
    if not (is_a_terminal(sys.stdin) and is_a_terminal(sys.stdout)):
        raise click.UsageError("config compose asks questions, so it needs a terminal")
    # A preview writes nothing, so where PATH is does not matter to it.
    if not preview and path.exists():
        raise click.UsageError(_compose_exists(path))
    if not preview and not path.parent.is_dir():
        raise click.UsageError(f"{path.parent} is not a folder; make it first")

    try:
        answers = ask_answers(_ClickAsker())
    except (click.Abort, KeyboardInterrupt) as exc:
        # P5 puts an abort on 8, as every run's exit handler does; click alone
        # would print "Aborted!" and exit 1. Nothing has been written.
        click.echo("sopuli: aborted", err=True)
        raise SystemExit(ExitCode.ABORTED) from exc
    text = render_compose(answers)
    # A failure here is a bug in the renderer: every answer was checked.
    validate_text(text)

    if preview:
        click.echo(text, nl=False)
        return

    try:
        handle = create_owner_only(path)
    except FileExistsError as exc:
        # Made by someone else while the questions were asked.
        raise click.UsageError(_compose_exists(path)) from exc
    try:
        with handle:
            handle.write(text.encode("utf-8"))
    except OSError:
        # A partial file would make the next run refuse PATH as existing.
        path.unlink(missing_ok=True)
        raise
    for line in compose_next_steps(answers, path):
        click.echo(line)

    if not click.confirm("Run doctor with the new file now?", default=True):
        return
    # A process of its own, so doctor reads the new file as any later run will,
    # through discovery and every layer of the boundary.
    finished = subprocess.run(  # noqa: S603 - our own interpreter and module
        [sys.executable, "-m", "sopuli", "--config", str(path), "doctor"], check=False
    )
    if finished.returncode:
        raise SystemExit(finished.returncode)


def _compose_exists(path: Path) -> str:
    return f"{path} exists, and config compose never overwrites a file"


class _ClickAsker:
    """:class:`sopuli.compose_flow.Asker` on click's prompts."""

    def text(self, prompt: str, *, default: str | None = None) -> str:
        return str(click.prompt(prompt, default=default, show_default=bool(default)))

    def choice(self, prompt: str, options: tuple[str, ...], *, default: str | None = None) -> str:
        return str(click.prompt(prompt, type=click.Choice(options), default=default))

    def confirm(self, prompt: str, *, default: bool) -> bool:
        return click.confirm(prompt, default=default)

    def say(self, message: str) -> None:
        click.echo(message)


def main() -> None:
    """Console-script entry point.

    click handles usage errors itself and exits 2, which is what the exit code
    table already specifies, so that path is left alone. This wrapper exists for
    the other one: an unexpected exception should reach the user as a message
    and exit 1, never as a traceback.

    **This is the boundary's text half.** The JSON half -- the run document, for
    every exit but 2 -- is emitted before the exception gets here, by the exit
    handler in :mod:`sopuli.invocation`, which is the only place that has the
    open document to attach an error to. What is left here is the message a human
    reads on stderr and the process exit code, both of which happen whatever
    ``--output`` said.

    Stream encoding is settled here rather than inside a command because it is a
    property of the process, not of any one verb: by the time a command runs,
    click may already have written a usage error to a cp1252 stderr. Tests that
    drive commands through ``CliRunner`` bypass this deliberately -- their
    streams are UTF-8 already, and ``tests/test_stream_encoding.py`` exercises
    the real thing through a real pipe.
    """
    configure_streams()
    try:
        cli.main(standalone_mode=True)
    except SystemExit:
        raise
    except ConfigError as exc:
        # P5 gives a bad configuration its own exit code, so a scheduler can tell
        # "fix your file" from "you typed the command wrong" and from "something
        # broke". The error already knows its own location, hint and code --
        # printing it is all that is left to do. `ArgumentError` comes through
        # here too, carrying exit 2 (J7).
        _print_error(str(exc))
        raise SystemExit(exc.exit_code) from exc
    except LockDeniedError as exc:
        # P5's exit 7, and the message carries the holder -- who is running
        # what, since a lock a colleague holds and a lock a dead process holds
        # need opposite responses. This arm and `_classify` in
        # `sopuli.invocation` have to agree: the document's `exit_code` is
        # defined as equal to the process's.
        _print_error(str(exc))
        raise SystemExit(ExitCode.LOCK_HELD) from exc
    except StoreError as exc:
        # A store carries its own exit code and category -- a login failure is
        # P5's exit 6, a store that cannot fence a lock is exit 5 -- and the run
        # document already reports it from `_classify`.
        # Without this arm the process would exit 1 while its own document said
        # otherwise, and `exit_code` is defined as equal to the process's.
        _print_error(str(exc))
        raise SystemExit(exc.exit_code) from exc
    except LockError as exc:
        # Everything else about a lock, which today is `LockStolenError`, and
        # deliberately *not* 7. Exit 7 tells a scheduler nothing ran -- the
        # canonical recipe in `03-json-output.md` §6 pairs it with 6 under
        # "sopuli could not run" -- and a stolen lock is found at a fence check,
        # which may be the check before a run's *second* target. Saying "nothing
        # happened" there would be the one wrong answer.
        #
        # A command that knows what it applied reports exit 4 from its own
        # document and never reaches this handler. Reaching it means nobody could
        # say, and generic failure is what that is.
        _print_error(str(exc))
        raise SystemExit(ExitCode.FAILURE) from exc
    except DriverError as exc:
        # A driver carries its own exit code and category, the way a store does
        # -- and here it is load-bearing rather than tidy:
        # `UnsupportedCapabilityError` is exit 5, and invariant 4 makes that a
        # promise. Without this arm the catch-all below would report it as
        # generic failure, and a command refusing a capability at plan time
        # would be indistinguishable from one that broke.
        #
        # `__str__` already renders the hint, so there is nothing to add here.
        _print_error(str(exc))
        raise SystemExit(exc.exit_code) from exc
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all at the boundary
        # An exception none of the arms above classifies. A driver error inside
        # a per-account finding keeps its category, vendor code and hint through
        # `_as_error`, and one that escapes a command whole is handled above, so
        # what reaches here is unclassified and generic failure is what it is.
        _print_error(f"{type(exc).__name__}: {exc}")
        raise SystemExit(ExitCode.FAILURE) from exc


def _print_error(message: str) -> None:
    """The one line :func:`main` prints for a run that failed as a whole.

    The message is the exception's, and it carries text from outside the tool:
    an ORA- message, a vault error body, a lock holder. So every control
    character in it is shown rather than sent (#859).
    """
    click.echo(f"sopuli: {printable(message, colour=False)}", err=True)


def _echo_err(text: str, *, run: Invocation) -> None:
    """A line for stderr outside the emitter: a plan before a prompt, a hand-over.

    It carries text from outside the tool, such as a lock holder from the
    vault, so every control character is shown rather than sent (#859). Colour
    is decided for stderr by the run's own `--color` choice and `NO_COLOR`, the
    way the emitter decides it for stdout (:func:`sopuli.output.emit.echo_err`).
    """
    echo_err(text, color_choice=run.emitter().color_choice)


def _confirm(question: str, **options: Any) -> bool:
    """``click.confirm`` with its question made printable (#859).

    A question can name a lock holder from the vault, and a ``\\r`` in one
    would overwrite the question being answered.
    """
    return bool(click.confirm(printable(question, colour=False), **options))


@cli.group("keyring")
def keyring_group() -> None:
    """Write and remove the tool's own credentials in the OS keyring."""


@keyring_group.command("set")
@click.argument("entry", metavar="NAME")
@click.option(
    "--replace",
    is_flag=True,
    default=False,
    help="Replace an entry that holds a different value.",
)
@global_options_config_optional
def keyring_set(entry: str, replace: bool, run: Invocation) -> str:
    """Store a credential the tool reads, such as a vault token, in the OS keyring.

    The entry is NAME under the service `sopuli`, which a config reads with
    `{ keyring: NAME }` or an admin credential's `method: keyring` and
    `entry: NAME`. The keyring is Windows Credential Manager, the macOS
    Keychain, or the Secret Service or KWallet on Linux, as the user who runs
    the command. Install the extra `sopuli-dba[keyring]` first.

    The value is read from stdin when it is piped or redirected, with one
    trailing newline removed. At a terminal the command asks for it twice and
    does not show it. It is never an option, because the process list shows
    the command line. Git Bash's terminal (mintty) without `winpty` looks
    like a pipe, so there the command reads stdin without asking: pipe the
    value in, or use Windows Terminal.

    The command needs no config, so it can run on a new machine before the
    config can authenticate. When a config is loaded and names no such entry,
    the output says so. `--dry-run` shows what would change and writes
    nothing.

    Running it again with the same value changes nothing and reports
    `unchanged`. Replacing an entry that holds a different value needs
    `--replace`: every run that reads the entry will use the new value.
    Without it, the command exits 8.
    """
    _refuse_vault_options(run, WHERE_SET)
    name = check_name(entry)
    # The backend first: a machine with no keyring refuses before anybody is
    # asked to type a value it cannot store.
    os_keyring.backend(where=WHERE_SET)
    # No stdin at all, under a service launcher, reads as empty and is refused
    # as an empty value, with its hint.
    stdin = getattr(sys.stdin, "buffer", None) or io.BytesIO()
    value = read_value(name, stdin=stdin, terminal=is_a_terminal(sys.stdin), ask=getpass.getpass)
    change = set_entry(name, value, config=run.loaded_config, replace=replace, dry_run=run.dry_run)
    return _keyring_done(run, change)


@keyring_group.command("delete")
@click.argument("entry", metavar="NAME")
@global_options_config_optional
def keyring_delete(entry: str, run: Invocation) -> str:
    """Remove a credential the tool reads from the OS keyring.

    The entry is NAME under the service `sopuli`, as `keyring set` writes it.
    The command needs no config. An entry that is not there is reported as
    `absent` and the command exits 0, so running it twice is safe.
    `--dry-run` shows what would change and deletes nothing.
    """
    _refuse_vault_options(run, "keyring delete")
    change = delete_entry(check_name(entry), config=run.loaded_config, dry_run=run.dry_run)
    return _keyring_done(run, change)


def _refuse_vault_options(run: Invocation, where: str) -> None:
    """Refuse a vault option the `keyring` verbs would ignore.

    They open no vault, so a token file or an address would do nothing, and a
    run that ignores an option looks as though it used it.
    """
    given = (("--vault-token-file", run.vault_token_file), (ADDR_FLAG, run.vault_addr))
    written = [flag for flag, value in given if value is not None]
    if written:
        raise click.UsageError(
            f"{', '.join(written)} cannot be honoured by `{where}`, which opens no vault"
        )


def _keyring_done(run: Invocation, change: Change) -> str:
    """Fill the run document and the text from what a `keyring` verb did."""
    document = run.document
    document.keyring = build_keyring(change.report)
    lines = render_keyring(change.report)
    for one in change.diagnostics:
        if one.level == "warning":
            # Printed with every other verb's warnings.
            document.warn_in_text(one)
        else:
            # A note about this entry, so it closes the section, as `lock
            # break`'s "nothing to break" does.
            document.diagnostics.append(one)
            lines.append(f"note: {one.message}")
    document.finish(ExitCode.SUCCESS, Summary(total=1, ok=1, changed=int(change.changed), failed=0))
    return "\n".join(lines).rstrip("\n")


@cli.group("sql")
def sql_group() -> None:
    """Run one statement on the selected targets (UC-3). Oracle, PostgreSQL,
    MySQL, MariaDB and SQL Server.

    The statement runs as the account `run_as:` or `--as` names, never as the
    account the tool uses for its own work.
    """


@sql_group.command("run")
@target_selector_options
@click.option(
    "--file",
    "path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    metavar="PATH",
    help="Read the statement from this UTF-8 file. Without it, from stdin.",
)
@click.option(
    "--as",
    "as_user",
    metavar="USER",
    help=(
        "Connect as this account, and ask for its password at the terminal. Wins over "
        "`run_as:`. Give the statement with `--file`, as stdin is the terminal then."
    ),
)
@click.option(
    "--max-result-rows",
    type=click.IntRange(min=0),
    metavar="N",
    help=(
        f"Show at most N rows from each target, {sql_run.DEFAULT_MAX_ROWS} unless given. A "
        "target with more is marked truncated. A read only."
    ),
)
@click.option(
    "--timeout",
    type=click.IntRange(min=1),
    default=sql_run.DEFAULT_TIMEOUT,
    show_default=True,
    metavar="SECONDS",
    help="Stop a statement that runs longer than this on a target.",
)
@click.option(
    "--write",
    is_flag=True,
    default=False,
    help=(
        "Run an UPDATE, INSERT, MERGE or DELETE. Needs a selector, a row guard, and, "
        "on a real run, `--plan`."
    ),
)
@click.option(
    "--expect-rows",
    type=int,
    metavar="N",
    help="With `--write`: commit on a target only when the statement changed exactly N rows.",
)
@click.option(
    "--max-rows",
    type=int,
    metavar="N",
    help="With `--write`: commit on a target only when the statement changed at most N rows.",
)
@click.option(
    "--plan",
    "plan_given",
    metavar="HASH",
    help="With `--write`: the plan fingerprint the dry run printed. A real write needs it.",
)
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Required where `safety.confirm_environments` applies.",
)
@global_options
def sql_run_command(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    groups: tuple[str, ...],
    path: Path | None,
    as_user: str | None,
    max_result_rows: int | None,
    timeout: int,
    write: bool,
    expect_rows: int | None,
    max_rows: int | None,
    plan_given: str | None,
    confirm: bool,
    run: Invocation,
) -> str:
    """Run one statement on each selected target, and show what each returned.

    The statement comes from `--file`, or from stdin. It runs as the account
    `run_as:` names, or as `--as USER`, and never as the account in `admin:`.
    Every target is connected first, and if any session turns out to be that
    account, no statement runs anywhere.

    Without `--write`, the statement is a SELECT or WITH. It runs in a
    read-only transaction that is always rolled back. Exit 0 when every target
    answered, 4 when some did not, 1 when none did, and 5 when no target is of
    a product this command runs on. A target of another product is left out
    of the first three.

    With `--write`, the statement is an UPDATE, INSERT, MERGE or DELETE, and
    the run needs a selector and a row guard, `--expect-rows N` or `--max-rows
    N`. Run it with `--dry-run` first: that runs the statement on every target,
    rolls it back, shows each row count, and prints the plan fingerprint. The
    real run needs that fingerprint as `--plan`, and refuses when the
    statement, the guard or a target changed, and when a target did not
    connect. It runs the targets in sorted order, commits each one whose row
    count passes the guard, and stops at the first target that fails. A write
    that changes no row is rolled back. Exit 0 when every target committed or
    changed no row, 4 when some committed and some did not, 1 when none
    committed, and 5 when no target is of a product this command runs on. A
    target of another product is skipped and does not change the exit code.
    On MySQL and MariaDB a write that names a table without transactions,
    such as MyISAM, is refused before any statement runs. On SQL Server, a
    read or a write that the server reads as more than one statement is
    refused before any statement runs, and the statement runs in master, so
    name another database's objects by three-part names.

    It runs on Oracle, PostgreSQL, MySQL, MariaDB and SQL Server.
    """
    if write:
        if max_result_rows is not None:
            raise click.UsageError(
                "--max-result-rows applies to a read only; a write returns no rows"
            )
        return _sql_write(
            (selectors, targets, groups),
            path,
            as_user,
            timeout,
            (expect_rows, max_rows),
            plan_given,
            confirm,
            run,
        )
    used = [
        name
        for name, value in (
            ("--expect-rows", expect_rows),
            ("--max-rows", max_rows),
            ("--plan", plan_given),
            ("--confirm", True if confirm else None),
        )
        if value is not None
    ]
    if used:
        raise click.UsageError(f"{', '.join(used)} applies to --write only")
    document = run.document
    run = _ask_once_per_login(run, as_user, path)
    selection = selected(selectors, targets, (), groups, ())
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None
    statement = _sql_statement(path, config, as_user)
    if statement.kind is not StatementKind.READ:
        # On SQL Server a WITH may lead to a write (UC-3 §3).
        if statement.keyword == "WITH":
            opening = "is a WITH that changes data"
            reads = "`sql run` reads with SELECT, and with a WITH that leads to a SELECT"
        else:
            opening = f"starts with {statement.keyword}, which changes data"
            reads = "`sql run` runs SELECT and WITH"
        raise StatementRefusedError(
            f"the statement {opening}, and `--write` was not given",
            hint=f"{reads}. A write needs `--write`, a selector and a row guard",
        )
    document.statement = sql_view.statement_section(statement)

    connections = sql_run.connect_all(
        config,
        as_user,
        open_session=lambda target, who: _open_sql_session(target, run, config, who),
        finding=_finding,
        attended=run.prompt is not None,
    )
    try:
        # On SQL Server a second statement needs no `;`, and only the server
        # can see it (#1728, Q1).
        sql_run.check_statement(connections, statement, timeout_ms=timeout * 1000)
    except BaseException:
        sql_run.close_all(connections)
        raise
    outcomes = sql_run.run_read(
        connections,
        statement,
        max_rows=sql_run.DEFAULT_MAX_ROWS if max_result_rows is None else max_result_rows,
        timeout_ms=timeout * 1000,
        finding=_finding,
    )
    document.results = sql_view.build_results(outcomes)
    document.finish(sql_run.exit_code(outcomes), sql_view.summarise(outcomes))
    return sql_view.render_text(statement, outcomes)


def _sql_write(
    selectors: tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]],
    path: Path | None,
    as_user: str | None,
    timeout: int,
    guard_options: tuple[int | None, int | None],
    plan_given: str | None,
    confirm: bool,
    run: Invocation,
) -> str:
    """`sql run --write` (UC-3 §3 to §5).

    The gates run in `account suspend`'s order, and every one of them before a
    statement runs anywhere: `readonly`, the argv checks, the selection,
    `readonly` again on the selected estate, the statement check, the plan,
    `max_targets` and the half of `confirm_environments` that needs nobody to
    answer. Then every target is connected and its identity read, and the
    fingerprint is computed. A real run is refused when a target did not
    connect, then when `--plan` differs, and only then is the operator asked.
    A dry run says whether a `--plan` it was given matches. The sessions are
    closed in one place, here.

    ``refuse_if_nobody_to_ask`` is not called: it asks about `admin:`, which
    `sql run` never uses. :func:`~sopuli.safety.refuse_run_as_unattended`
    asks the same about the run-as account, inside ``connect_all``, before a
    socket opens.
    """
    document = run.document
    action = "running a write statement"
    reads = (
        "read instead with `sopuli sql run` and a SELECT, without --write; a --dry-run "
        "write is refused too"
    )
    refuse_if_readonly(run.resolved, action=action, reads=reads)
    guard = row_guard(*guard_options)
    if guard is None:
        raise click.UsageError(
            "--write needs a row guard: --expect-rows N (exactly N rows) or --max-rows N "
            "(at most N rows) on each target"
        )
    select, targets, groups = selectors
    selection = selected(select, targets, (), groups, ())
    if selection.is_everything:
        raise click.UsageError(
            "--write needs a selector: --target, --select or --group. Without one a "
            "write reaches no target, never all of them"
        )
    if not run.dry_run and plan_given is None:
        raise click.UsageError(
            "a real --write needs --plan HASH: run it with --dry-run first, check the "
            "row counts, and give the plan fingerprint it prints"
        )
    run = _ask_once_per_login(run, as_user, path)
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None
    run = _with_estate_safety(run, config, every_target=True)
    refuse_if_readonly(run.resolved, action=action, estate=config, every_target=True, reads=reads)

    statement = _sql_statement(path, config, as_user)
    if statement.kind is not StatementKind.WRITE:
        raise StatementRefusedError(
            f"the statement starts with {statement.keyword}, which reads, and `--write` was given",
            hint="run a SELECT or WITH without --write",
        )
    document.statement = sql_view.statement_section(statement)

    plan = plan_builder.build_for_accounts(
        config, sql_run.planned_accounts(config, as_user), intent=["sql_write"]
    )
    refuse_if_over_limit(run.resolved, plan.blast_radius, action=action)
    _record_plan(
        plan,
        run,
        noun="write",
        confirmation_required=_asks_environments(plan, run),
        secret_column=False,
    )
    demand = _refuse_unconfirmable(
        plan, run, action=action, confirmed=confirm, noun="write", secret_column=False
    )

    connections = sql_run.connect_all(
        config,
        as_user,
        open_session=lambda target, who: _open_sql_session(target, run, config, who),
        finding=_finding,
        attended=run.prompt is not None,
        need_identity=True,
    )
    try:
        computed = sql_run.plan_fingerprint(connections, statement, guard)
        document.statement = sql_view.statement_section(statement, computed)
        note = None
        if run.dry_run:
            if plan_given is not None:
                note = sql_run.plan_note(plan_given, computed)
                document.diagnostics.append(Diagnostic(level="info", message=note))
        else:
            assert plan_given is not None  # refused above
            sql_run.refuse_unconnected(connections)
            sql_run.refuse_another_plan(plan_given, computed)
        # Dry or real: a dry run that a rollback could not undo is not a dry
        # run, and a second statement in the text is not the one planned.
        sql_run.check_statement(connections, statement, timeout_ms=timeout * 1000)
        _ask_environments(plan, run, demand, action=action, noun="write", secret_column=False)
        outcomes: list[sql_run.TargetOutcome] = []
        try:
            sql_run.run_write(
                connections,
                statement,
                guard,
                commit=not run.dry_run,
                timeout_ms=timeout * 1000,
                finding=_finding,
                into=outcomes,
            )
        except BaseException:
            # Ctrl-C part way: a target may have committed, so the record is
            # kept on the document and shown before the interrupt goes on.
            document.results = sql_view.build_results(outcomes, write=True)
            document.summary = sql_view.summarise_write(outcomes)
            with suppress(Exception):
                _echo_err(
                    sql_view.render_write(statement, outcomes, computed, dry_run=run.dry_run),
                    run=run,
                )
            raise
    finally:
        sql_run.close_all(connections)
    document.results = sql_view.build_results(outcomes, write=True)
    document.finish(
        sql_run.write_exit_code(outcomes, dry_run=run.dry_run),
        sql_view.summarise_write(outcomes),
    )
    text = sql_view.render_write(
        statement,
        outcomes,
        computed,
        dry_run=run.dry_run,
        note=note,
        asks=_asks_environments(plan, run),
        unconnected=[
            one.target.name
            for one in connections
            if one.session is None and not one.unsupported and not one.logged_in
        ],
    )
    return render_plan(plan, noun="write", secret_column=False) + "\n\n" + text


def _ask_once_per_login(
    run: Invocation, as_user: str | None, path: Path | None = None
) -> Invocation:
    """``run`` with a prompt that asks once for each run-as login.

    ``--as`` asks once for the user, for every target. A ``run_as:`` with
    ``auth: prompt`` asks once for each place the file declares it and each user
    name, so an inherited ``defaults.run_as`` asks once and a ``run_as:`` written
    on each target asks on each (#1677). ``--as`` with nobody at the terminal is
    a usage error. ``path`` is the ``--file`` the statement comes from, if one
    was given.
    """
    if as_user is None:
        if run.prompt is None:
            return run
        return replace(run, prompt=AskOncePerUser(run.prompt, by_declaration=True))
    if run.prompt is None:
        # stdin is not a terminal, so there is nobody to type the password.
        if path is not None:
            raise click.UsageError("--as needs a terminal to ask for the password")
        raise click.UsageError(
            "--as needs a terminal to ask for the password; run it from a terminal "
            "and give the statement with --file PATH"
        )
    # One account named on the command line is one password, however many
    # targets the run covers.
    return replace(run, prompt=AskOncePerUser(run.prompt))


def _sql_statement(path: Path | None, config: Config, as_user: str | None) -> Statement:
    """The statement, read and checked. Only ``--file`` is offered where a
    password is typed at the terminal."""
    typed = any(run_as_prompts(target, as_user) for target in config.expanded_targets)
    raw = _read_statement(path, typed=typed or as_user is not None)
    return classify_for(raw, _statement_dialects(config))


def _statement_dialects(config: Config) -> set[Dialect]:
    """The dialect of each selected target `sql run` runs on (UC-3 §3).

    A target of a product the command does not run on is skipped, so its rules
    do not refuse a statement it will never see.
    """
    dialects = set()
    for target in config.expanded_targets:
        try:
            require_command(target.target, sql_run.COMMAND)
        except DriverNotImplementedError:
            continue
        dialects.add(Dialect(target.target.type))
    return dialects


def _read_statement(path: Path | None, *, typed: bool) -> str:
    """The statement, from ``path`` or from stdin, as UTF-8.

    A terminal on stdin is a usage error: the statement is never typed at a
    prompt. Where a password is typed (``typed``: ``--as``, or a ``run_as:``
    with ``auth: prompt``), the terminal is for the password, so only
    ``--file`` is offered. A run with no stdin at all, or one that cannot be
    read, is the same usage error. The bytes are decoded strictly, whatever
    the console's own encoding, and a UTF-8 byte order mark, which Windows
    editors and PowerShell write, is not part of the statement.
    """
    only_file = "give the statement with --file PATH"
    either = f"{only_file}, or pipe it to stdin"
    if path is not None:
        data, source = path.read_bytes(), f"--file {path}"
    else:
        if is_a_terminal(sys.stdin):
            raise click.UsageError(only_file if typed else either)
        stream = getattr(sys.stdin, "buffer", None)
        if stream is None:
            raise click.UsageError(f"there is no stdin to read; {only_file}")
        try:
            data = stream.read()
        except (OSError, ValueError) as error:
            raise click.UsageError(f"stdin cannot be read ({error}); {only_file}") from error
        source = "stdin"
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise click.UsageError(f"{source}: the statement is not UTF-8") from error


def _open_sql_session(
    target: ExpandedTarget, run: Invocation, config: Config, as_user: str | None
) -> Session:
    """One connection to ``target`` as the run-as account (UC-3 §2).

    Never with ``admin:``. :func:`~sopuli.admin.resolve_run_as` reads the
    password, and it goes only to the driver's ``connect``. A password from an
    environment variable is flagged with `SOPULI-W022`, once per target, as
    :func:`_admin_credential` flags the admin's.
    """
    driver = driver_for(target.target, _driver_context(run, config))
    resolved = resolve_run_as(target, env=os.environ, prompt=run.prompt, as_user=as_user)
    already = {(one.code, one.target) for one in run.document.diagnostics if one.code is not None}
    run.document.diagnostics.extend(
        one
        for one in admin_diagnostics(target.name, resolved, label="run-as")
        if (one.code, one.target) not in already
    )
    try:
        return driver.connect(target, resolved.credential)
    except AuthenticationError:
        if resolved.method == PROMPT:
            # A refused typed password is not kept for another target (UC-3 §2).
            forget_typed(run.prompt, target, resolved.credential.username)
        raise


@cli.group("user")
def user_group() -> None:
    """Create the declared accounts and keep their roles (UC-4). Every supported product.

    The work runs as the account `run_as:` or `--as` names, never as the
    account the tool uses for its own work.
    """


@user_group.command("apply")
@select_option
@click.option(
    "--as",
    "as_user",
    metavar="USER",
    help="Connect as this account, and ask for its password at the terminal. Wins over `run_as:`.",
)
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Required where `safety.confirm_environments` applies.",
)
@global_options
def user_apply_command(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    as_user: str | None,
    confirm: bool,
    run: Invocation,
) -> str:
    """Create the declared accounts that are missing, and grant their roles.

    On each selected target the command creates a declared account that does
    not exist, and the default and temporary tablespaces, quotas and profile
    the config declares. An application account is created with the vault's
    `current` password. A personal account is created only where an entry
    names it in `accounts:`, with a new password delivered first by the
    unseen method `delivery:` names, and not expired; the run then records it
    as a reset is recorded. `delivery.method: manual` is refused for a
    create, exit 9. A run that selects a personal entry names its one account
    with `--account`.

    It grants each declared role the account lacks and makes it a default
    role. With `roles_exact: true` it revokes the roles the config does not
    list, never a built-in role and never a privilege granted directly. It
    changes the attributes of an existing account that differ, except a
    default tablespace on an account that owns segments, which it reports. It
    never changes an existing account's password and never writes the
    vault's credentials.

    On PostgreSQL it creates an account as a `LOGIN` role, in lower case, with
    no tablespace or profile, and grants each declared role inherited, as it
    has no default roles.

    On MySQL it creates an account as the config writes it, `user@host`,
    with no other attribute. A role is named as `user@host` too.

    On MariaDB it creates an account as the config writes it, `user@host`,
    with the plugin `mariadb.plugin` names, and makes the one declared role
    its default role. A role is named alone, with no host. An existing
    account's plugin is reported, never changed.

    On SQL Server it creates a login as the config writes it, with the policy
    flags `mssql.check_policy` and `mssql.check_expiration` declare, policy
    on and expiration off by default, and gives it a user in each database
    `mssql.databases` lists, the first its default. Each role is a database
    role, granted in each of those databases. An existing login's flags are
    set to the declared ones, except while `MUST_CHANGE` is pending or a
    `creds apply` or an unseen reset has recorded them in the vault, which
    the run reports. A
    personal entry declared by `role:` gets roles only, and leaves the flags
    of the logins it admits alone.

    It connects as the account `run_as:` or `--as` names. On Oracle that needs
    `CREATE USER`, `ALTER USER`, and `ADMIN OPTION` or `GRANT ANY ROLE` for
    each role; on PostgreSQL, `CREATEROLE` without superuser, and `ADMIN
    OPTION` on each role; on MySQL, `CREATE USER`, and `WITH ADMIN OPTION` on
    each role or `ROLE_ADMIN`; on MariaDB, `CREATE USER`, `WITH ADMIN OPTION`
    on each role, and `UPDATE` on the `mysql` schema to set a default role;
    on SQL Server, `ALTER ANY LOGIN`, and in each database a user, `ALTER
    ANY USER`, `VIEW DEFINITION`, and `ALTER` on each role, or membership of
    `db_owner` for a fixed role. A PostgreSQL superuser, and a MySQL account
    that can use `SYSTEM_USER`, are refused with exit 9 before any account is
    read. Before anything changes, the command reads every account on every
    target and refuses the whole run, exit 5, where a target
    lacks a declared role, profile or tablespace, or the run-as account lacks
    a right. An account to create with no
    `current` in the vault is refused, exit 1: seed it with `creds generate
    --promote`. While a `pending` is staged, the account is created with
    `current`, and `creds apply` finishes the rotation.

    Running it twice changes nothing the second time, and draws no second
    password. Exit 0 when every account matches the config, 4 when some do
    and some do not, and 1 when none does. Exit 7 when another run holds the
    lock on a personal account to create.
    """
    document = run.document
    action = "provisioning accounts"
    refuse_if_readonly(run.resolved, action=action)
    if as_user is not None and run.prompt is None:
        raise click.UsageError("--as needs a terminal to ask for the password")
    run = _ask_once_per_login(run, as_user)

    selection = selected(selectors, targets, accounts, groups, applications)
    # UC-4 §4: a selection with a personal entry names its one account,
    # decided from the command line and the config before anything connects.
    named = _personal_account_named(run.config, selection)
    selected_targets = _narrow(run.config, replace(selection, accounts=(), applications=()))
    candidates = (
        user_apply.personal_candidates(run.config, named, selected_targets.expanded_targets)
        if named is not None
        else []
    )
    if named is not None and any(
        one.account.upper() == named.upper() for one in selected_targets.bindings
    ):
        # An application binds the name on a selected target, so the run is
        # the application's: a `profile:` or `role:` entry adds no target,
        # and the run reaches, refuses and counts the application's targets only.
        candidates = [one for one in candidates if one.named is not None]
    if named is None:
        refuse_unknown(run.config, selection)
    else:
        # A name that no application binds and no personal entry could
        # declare on a selected target is a typo, refused before anything
        # connects (#1749).
        refuse_unknown(run.config, replace(selection, accounts=()))
        bound = {one.upper() for entry in run.config.applications for one in entry.accounts}
        if not candidates and named.upper() not in bound:
            refuse_undeclared_account(named)
    config = _narrow(run.config, selection)
    if candidates:
        # The personal accounts' targets join the application accounts'
        # (invariant 5: each candidate is the file's own entry's).
        names = {one.name for one in config.expanded_targets} | {c.target for c in candidates}
        config = replace(
            config,
            expanded_targets=tuple(
                one for one in selected_targets.expanded_targets if one.name in names
            ),
        )
    document.selection = selection.as_json() or None
    config = binding_stores.complete(config, env=os.environ, estate=run.config)
    # A personal account's target holds no binding, so every target the run
    # reaches counts for the safety settings, as for the `account` verbs.
    run = _with_estate_safety(run, config, every_target=bool(candidates))
    refuse_if_readonly(run.resolved, action=action, estate=config)

    bindings = list(config.bindings)
    personal_on = {one.target for one in candidates}
    reached = [
        one
        for one in config.expanded_targets
        if one.name in personal_on or any(b.target == one.name for b in bindings)
    ]
    _refuse_unbuilt(reached)
    refuse_run_as_unattended(
        reached, as_user, attended=run.prompt is not None, command="user apply"
    )
    plan = _user_apply_plan(config, bindings, candidates)
    refuse_if_over_limit(run.resolved, plan.blast_radius, action=action)
    _record_plan(
        plan,
        run,
        noun="account",
        confirmation_required=bool(plan.units) and _asks_environments(plan, run),
    )
    if not plan.units:
        document.finish(ExitCode.SUCCESS, Summary())
        return render_plan(plan, noun="account") + "\n\nnothing to apply"
    # The plan is complete only once every account is read, so it is shown
    # after the reads, before the question (#1261).
    demand = _refuse_unconfirmable(
        plan, run, action=action, confirmed=confirm, noun="account", show=False
    )
    if any(run_as_prompts(target, as_user) for target in reached):
        # A password is asked for at the logins below, so the operator sees
        # what the run is about before typing it (invariant 8, #1261). This is
        # the plan as the config gives it; the steps follow once the accounts
        # are read.
        _show_plan(plan, run, noun="account")

    connections = sql_run.connect_all(
        replace(config, expanded_targets=tuple(reached)),
        as_user,
        open_session=lambda target, who: _open_sql_session(target, run, config, who),
        finding=_finding,
        attended=run.prompt is not None,
        command=user_apply.COMMAND,
    )
    results: list[user_apply.AccountResult] = []
    # Each target a `CREATE USER` carried a password to, and how (SOPULI-W031).
    sent: list[tuple[str, Encryption]] = []
    # What the run noted about a personal account's first password: SOPULI-W024
    # at plan time, then W061, W025 and W026 after its target.
    noted: list[Diagnostic] = []
    # Each personal account's hand-over, rendered. **It holds the retrieval
    # credential** (invariant 2, site 5): printed after the table, or to stderr
    # under a machine format, and never put in the document.
    shown: list[str] = []
    handing: _PersonalHandover | None = None
    # A lock another run took from this one, which stops the run (UC-2 §3.3).
    stolen: LockStolenError | None = None
    try:
        plans = _plan_user_apply(connections, config, bindings, run, personal=candidates)
        read_all = all(one.session is not None for one in connections)
        if named is not None and read_all and user_apply.nothing_declared(list(plans.values())):
            # Only a predicate could admit the name, every target was read,
            # and none admitted it: a typo, refused before anything changes.
            # A dry run that could not reach a target cannot tell, so it
            # reports that target as failed instead.
            refuse_undeclared_account(named)
        secrets, notes = _user_apply_secrets(plans, config, run)
        planned = [one for each in plans.values() for one in each.accounts]
        # The plan again, with each unit's intent the steps planned for it, and
        # the step table after it. As in `creds apply`, it is printed once: on
        # stdout at the head of the result, and on stderr only before a question.
        plan = _with_planned_intent(plan, planned)
        _record_plan(plan, run, noun="account", confirmation_required=_asks_environments(plan, run))
        document.plan_text = "\n\n".join(
            [render_plan(plan, noun="account"), user_apply_view.render_steps(planned)]
        )
        # The delivery's plan-time refusals (UC-4 §4, §5.2), before the
        # question, for the personal accounts the plan will create.
        handing = _personal_handover_gates(run, config, planned, reached, named)
        if handing is not None and config.reset_records is None:
            noted.append(no_reset_record())
            document.diagnostics.append(noted[-1])
        # A question shows the plan with its steps, even where the plan as the
        # config gives it was shown before a password was typed. Without a
        # question, nothing prints it to stderr again.
        if demand is not None:
            document.plan_shown = False
        _ask_environments(plan, run, demand, action=action, noun="account")
        create = None
        if handing is not None:
            # After the question, so an operator who answers no has not
            # logged in to the delivery store (UC-2 §6.6, #1257).
            handing = _open_personal_handover(run, config, handing, selection)
            create = _personal_creator(config, handing)
        manager = handing.manager if handing is not None else None
        keys = handing.keys if handing is not None else []
        try:
            # UC-2 §3.3's lock on each account the plan will create, after the
            # plan and before the first delivery (UC-4 §5.2). Exit 7 where
            # another run holds one, and nothing has changed.
            with manager.holding(keys) if manager is not None and keys else nullcontext():
                for one in sorted(connections, key=lambda each: each.target.name):
                    name = one.target.name
                    if one.session is None:
                        # Only a dry run gets here: a real run refused it above.
                        error = one.error or Error(category="connectivity", message="not connected")
                        on_target = [binding for binding in bindings if binding.target == name]
                        on_target += [
                            Binding(account=c.account, target=c.target)
                            for c in candidates
                            if c.target == name
                        ]
                        results += [user_apply.failed_row(binding, error) for binding in on_target]
                        continue
                    done: list[user_apply.AccountResult] = []
                    try:
                        user_apply.apply_target(
                            one.session,
                            plans[name].accounts,
                            secrets={a: value for (at, a), value in secrets.items() if at == name},
                            preview=run.dry_run,
                            finding=_finding,
                            into=done,
                            create_personal=create,
                        )
                    finally:
                        # Before anything else, an interrupt included: a create
                        # issued here sent a password over this connection.
                        results += done
                        if any(row.created or row.password_sent for row in done):
                            sent.append((name, one.session.scope().encryption))
                        if handing is not None:
                            shown += _finish_personal(done, run=run, config=config, handing=handing)
        except LockDeniedError as denied:
            if manager is not None:
                _record_locks(document, manager, denied=denied)
            raise
        except LockStolenError as lost:
            # Another run took a lock this one held, found at the fence just
            # before a delivery (UC-2 §3.3). The run stops there, as
            # `account reset-password` stops: what was done is reported, and
            # the account whose lock was lost was not touched.
            stolen = lost
            if manager is not None:
                _record_locks(document, manager)
        except BaseException:
            # Ctrl-C part way: an account may already be created, so what was
            # done is kept on the document before the interrupt goes on, as
            # `sql run --write` keeps its outcomes.
            if manager is not None:
                _record_locks(document, manager)
            _note_rotations(results, notes)
            document.results = [user_apply_view.build_result(row) for row in results]
            document.summary = user_apply_view.summarise(results)
            document.diagnostics.extend(encryption_diagnostics(sent))
            document.diagnostics.extend(_personal_notices(results))
            if shown:
                # The hand-overs already made: an owner's account exists, or
                # may, and nothing else carries its token.
                _echo_err("\n\n".join(shown), run=run)
            raise
        else:
            if manager is not None:
                _record_locks(document, manager)
    finally:
        sql_run.close_all(connections)

    if stolen is not None:
        # The run stopped on a lock another run took: the account whose lock
        # was lost, and every account after it, are reported as not tried.
        results += user_apply.not_attempted(
            [plans[name] for name in sorted(plans)],
            results,
            f"the run stopped because another run took a lock it held: {stolen.message}",
        )
    _note_rotations(results, notes)
    document.results = [user_apply_view.build_result(row) for row in results]
    later = [*_personal_notices(results), *encryption_diagnostics(sent)]
    if stolen is not None:
        later.insert(0, Diagnostic(level="error", message=stolen.message, code=LOCK_LOST))
    document.diagnostics.extend(later)
    noted.extend(later)
    code = user_apply.exit_code(results)
    if stolen is not None:
        # `account reset-password`'s split: exit 7 says nothing happened, so
        # it holds only while nothing has.
        touched = any(
            row.changed or row.outcome_unknown or row.delivered is not None for row in results
        )
        code = ExitCode.PARTIAL if touched else ExitCode.LOCK_HELD
    document.finish(code, user_apply_view.summarise(results))
    told = render_notices(
        [*sorted({note for row in results for note in row.notes}), *(one.message for one in noted)]
    )
    body = user_apply_view.render(results, preview=run.dry_run)
    parts = [f"{document.plan_text}\n\n{body}", *told]
    if shown and run.is_json:
        # stdout carries the document, which has no property for a token, so
        # the hand-over goes to stderr, as `account reset-password` sends it.
        _echo_err("\n\n".join(shown), run=run)
    elif shown:
        parts += ["", "\n\n".join(shown)]
    return "\n".join(parts)


def _note_rotations(
    results: Sequence[user_apply.AccountResult], notes: Mapping[tuple[str, str], str]
) -> None:
    """``SOPULI-W081`` on each account created, or that a dry run would
    create, while its application has a `pending` staged, whatever happened
    to its later steps (UC-4 §5.1)."""
    for row in results:
        note = notes.get((row.target, row.account.upper()))
        if note is None or note in row.notes:
            continue
        if row.created or row.state == check_states.ACCOUNT_MISSING:
            row.notes.append(note)


def _with_planned_intent(
    plan: plan_builder.Plan, planned: Sequence[user_apply.AccountPlan]
) -> plan_builder.Plan:
    """``plan`` with each unit's intent the kinds of the steps planned for it,
    or ``none`` where the account matches the config or is turned away. A unit
    on a target that was not reached keeps the intent the verb started with."""
    kinds = {
        (one.binding.target, one.binding.account.upper()): tuple(
            dict.fromkeys(action.kind.value for action in one.actions)
        )
        if one.refusal is None
        else ()
        for one in planned
    }
    units = []
    for unit in plan.units:
        found = kinds.get((unit.target, unit.account.upper()))
        units.append(unit if found is None else replace(unit, intent=found or ("none",)))
    return replace(plan, units=tuple(units))


def _personal_account_named(config: Config, selection: Selection) -> str | None:
    """The one account `--account` names where the selection holds a
    `personal_accounts:` entry `user apply` acts on, or ``None`` where it
    holds none.

    UC-4 §4: such a run names its account, one, as every `account` verb does
    (UC-2 §2), whatever the targets hold. So it is decided from the command
    line and the config alone, before anything connects, and a run without it
    is a usage error, exit 2. `--application` selects application entries
    only. An entry that names its accounts is left out where `--account`
    names none of them; a `profile:` or `role:` entry counts on every
    selected target it binds.
    """
    if selection.applications:
        return None
    targets_only = replace(selection, accounts=(), applications=())
    on = {target.name for target in filter_estate(config, targets_only).expanded_targets}
    wanted = {account.upper() for account in selection.accounts}
    found = []
    for rule in config.personal_accounts:
        if not rule.is_user_apply_entry:
            continue
        if not any(target.name in on for target in select_targets(config, rule.targets)):
            continue
        if wanted and rule.accounts and not wanted & {name.upper() for name in rule.accounts}:
            continue
        found.append(rule.label)
    if not found:
        return None
    if len(selection.accounts) != 1:
        raise click.UsageError(
            "the selection holds `personal_accounts:` entries that `user apply` acts on ("
            + "; ".join(found)
            + "), so name the one account to set up with --account NAME, as every "
            "`account` verb does; or select application accounts with --application"
        )
    return selection.accounts[0]


def _user_apply_plan(
    config: Config,
    bindings: Sequence[Binding],
    candidates: Sequence[user_apply.PersonalCandidate],
) -> plan_builder.Plan:
    """The plan as the config gives it: a unit per application binding, then
    one per personal account and target the run reads. The blast radius
    counts both."""
    intent = _user_apply_intent(config, bindings, candidates)
    plan = plan_builder.build(config, intent=intent)
    if not candidates:
        return plan
    pairs = [(one.account, one.target) for one in candidates]
    personal = plan_builder.build_for_accounts(config, pairs, intent=intent)
    every = plan_builder.build_for_accounts(
        config, [(one.account, one.target) for one in bindings] + pairs, intent=intent
    )
    return replace(plan, units=(*plan.units, *personal.units), blast_radius=every.blast_radius)


@dataclass(frozen=True)
class _PersonalHandover:
    """How a run hands over the first password of each personal account it
    creates (UC-4 §5.2), proved usable before anything changed.

    ``targets`` are the targets with an account to create, ``paths`` each
    one's UC-2 §3.1 record, empty where no `reset_records:` is declared.
    ``backends``, ``manager`` and ``keys`` are added after the question, and
    stay empty under `--dry-run`, which delivers nothing and takes no lock.
    """

    account: str
    delivery: Delivery
    targets: Mapping[str, ExpandedTarget]
    paths: Mapping[str, str]
    channel: _NotifyChannel | None
    onepassword_token: Secret | None
    backends: Mapping[str, DeliveryBackend] = field(default_factory=dict)
    manager: LockManager | None = None
    keys: tuple[LockKey, ...] = ()


def _personal_handover_gates(
    run: Invocation,
    config: Config,
    planned: Sequence[user_apply.AccountPlan],
    reached: Sequence[ExpandedTarget],
    account: str | None,
) -> _PersonalHandover | None:
    """Refuse, before the question and before anything changes, a personal
    create whose password could not be handed over (UC-4 §4, §5.2), and say
    how it will be. ``None`` where the plan creates no personal account.

    The refusals are `account reset-password`'s, in its order, `--dry-run`
    included: no `delivery:`, or a method not built, exit 5; the seen path,
    `manual`, exit 9, because a new account has no owner at the DBA's desk; a
    method `safety.delivery.allowed_methods` does not permit, exit 8; then
    each delivery store, the record paths, and the notify channel.
    """
    creating = {
        one.binding.target
        for one in planned
        if one.personal and one.creates and one.refusal is None
    }
    if not creating or account is None:
        return None
    delivery = reset.deliverable(config.delivery)
    if delivery.is_seen:
        raise ConfigError(
            f"`delivery.method: {delivery.method}` cannot hand over a new account's first "
            f"password, and the run would create {account}",
            at=ROOT.key("delivery").key("method"),
            hint=(
                "the seen path is for a person locked out of an existing account; a new "
                "account's password goes by an unseen method (UC-4 §5.2). Name one under "
                "`delivery:`, or create the account by hand"
            ),
        )
    refuse_disallowed_method(run.resolved, delivery.method)
    targets = [target for target in reached if target.name in creating]
    _refuse_personal_delivery_store(config, delivery, targets)
    token = _refuse_undeliverable(run, config, delivery, targets)
    paths = _record_paths(config, account, targets)
    channel = _notify_channel(delivery)
    return _PersonalHandover(
        account=account,
        delivery=delivery,
        targets={target.name: target for target in targets},
        paths=paths,
        channel=channel,
        onepassword_token=token,
    )


def _open_personal_handover(
    run: Invocation, config: Config, handing: _PersonalHandover, selection: Selection
) -> _PersonalHandover:
    """``handing`` with its delivery backends and its lock manager, opened
    after the question (UC-2 §6.6, #1257). Under `--dry-run` there are no
    backends and no manager.

    A backend that takes the name the database stores is asked again on
    that name, the spelling the create gives: upper case on Oracle, and lower
    case on PostgreSQL (:func:`~sopuli.user_apply.created_name`).
    """
    targets = list(handing.targets.values())
    backends = _delivery_backends(
        run,
        config,
        handing.delivery,
        targets,
        account=handing.account,
        onepassword_token=handing.onepassword_token,
    )
    for name, backend in backends.items():
        stored = user_apply.created_name(handing.account, handing.targets[name].target.type)
        if backend.stored_name and stored != handing.account:
            backend.preflight(account=stored, target=name)
    manager = _reset_lock_manager(run, config, selection, command="user apply")
    keys = _reset_lock_keys(config, handing.account, targets) if manager is not None else []
    return replace(handing, backends=backends, manager=manager, keys=tuple(keys))


def _personal_creator(config: Config, handing: _PersonalHandover) -> user_apply.PersonalCreate:
    """The create step of a personal account: draw, deliver, then `CREATE
    USER` (UC-2 §6.4, UC-4 §5.2), through :func:`~sopuli.handover.deliver_then`.

    The lock's fence is checked first, as a reset checks it before its
    statements. A delivery that fails raises before the create, so nothing
    is created. A create that fails after the delivery raises
    :class:`~sopuli.user_apply.DeliveredNotCreatedError`: the store holds a
    value that logs in nowhere, or may, where the statement went out.

    The hand-over is put in ``held`` just before `CREATE USER` is issued, so
    an interrupt during it, after which the account may exist with that
    password, still leaves the token with the run to hand over.
    """

    def create(
        session: Any, one: user_apply.AccountPlan, held: list[user_apply.Delivered]
    ) -> user_apply.Delivered | user_apply.CreatedElsewhere:
        account, name = one.binding.account, one.binding.target
        target = handing.targets[name]
        key = _reset_lock_key(config, account, target)
        if handing.manager is not None and key is not None:
            # A lock another run took raises `LockStolenError`, which stops
            # the run before anything is delivered (UC-2 §3.3).
            handing.manager.check(key)
        # The plan read the account before the lock was taken. Read it again
        # under the lock: a run that created it in between leaves nothing to
        # deliver or create.
        observed = user_apply.observe(session, account, one.target_type, one.desired.databases)
        if observed.exists:
            return user_apply.CreatedElsewhere(observed, frozenset({account.upper()}))
        backend = handing.backends.get(name)
        if backend is None or one.policy is None:
            raise InternalFaultError(
                f"the run has no delivery for {account} on {name}, so it cannot be created",
                hint="this is a fault in sopuli: a personal create was planned without one",
            )
        made: list[Receipt | None] = []

        def ddl(secret: Secret) -> tuple[AccountChange, ...]:
            held.append(
                user_apply.Delivered(method=handing.delivery.method, receipt=made[0], secret=secret)
            )
            session.create_account(account, secret, one.desired)
            return ()

        try:
            deliver_then(
                one.policy,
                limit=one.limit,
                target=target,
                # The database stores the name in the spelling the create
                # gives it.
                account=(
                    user_apply.created_name(account, target.target.type)
                    if backend.stored_name
                    else account
                ),
                backend=backend,
                ddl=ddl,
                on_delivered=made.append,
            )
        except Exception as error:
            if made:
                raise user_apply.DeliveredNotCreatedError(error, made[0]) from error
            raise
        return held[0]

    return create


def _finish_personal(
    rows: Sequence[user_apply.AccountResult],
    *,
    run: Invocation,
    config: Config,
    handing: _PersonalHandover,
) -> list[str]:
    """After a target's steps: each personal account created there, or that
    may have been created before an interrupt, is handed over, notified and
    recorded, in `account reset-password`'s order (UC-2 §6.4), whatever
    happened to its grants. Returns the hand-overs,
    rendered: **each holds a retrieval credential**, which only the caller
    prints. The record says the password is not expired (UC-2 §4.1).

    Never raises for the notification or the record: the account exists and
    its owner can fetch its password, so each failure is a warning.
    """
    shown: list[str] = []
    for row in rows:
        delivered = row.delivered
        if delivered is None:
            continue
        receipt = delivered.receipt
        if receipt is not None:
            rendered = render_handover(receipt, account=row.account, target=row.target)
            if rendered is not None:
                shown.append(rendered)
            row.left_behind = receipt.left_behind
        row.notify_error = _notify(
            handing.channel,
            account=row.account,
            target=handing.targets[row.target],
            receipt=receipt,
        )
        path = handing.paths.get(row.target)
        if path is not None:
            row.record_error = _write_reset_record(
                run,
                config,
                path=path,
                account=row.account,
                target=row.target,
                delivery=handing.delivery,
                to=receipt.location if receipt is not None else None,
                expired=False,
                secret=delivered.secret,
                token=receipt.token if receipt is not None else None,
            )
    return shown


def _personal_notices(results: Sequence[user_apply.AccountResult]) -> list[Diagnostic]:
    """What a personal create could not finish, as `account reset-password`
    reports it: a 1Password item left behind (SOPULI-W061), a record not
    written (W025), and a notification not sent (W026)."""
    notes: list[Diagnostic] = []
    for row in results:
        if row.left_behind is not None:
            notes.append(handover_left_behind(row.account, row.target, row.left_behind))
        if row.record_error is not None:
            notes.append(reset_record_unwritten(row.record_error.path, row.record_error.reason))
        if row.notify_error is not None:
            notes.append(notification_unsent(row.account, row.target, row.notify_error))
    return notes


def _refuse_unbuilt(reached: Sequence[ExpandedTarget]) -> None:
    """Refuse the whole run where a selected target's product has no `user
    apply`, exit 5, with ``SOPULI-20006`` (UC-4 §4). Nothing connects, so a run
    never leaves one product set up and another not."""
    for target in reached:
        try:
            require_command(target.target, user_apply.COMMAND)
        except DriverNotImplementedError as error:
            raise user_apply.ProvisioningRefusedError(
                error.message, hint=error.hint, code=error.code
            ) from error


def _user_apply_intent(
    config: Config,
    bindings: Sequence[Binding],
    candidates: Sequence[user_apply.PersonalCandidate] = (),
) -> list[str]:
    """What `user apply` may do to each account; ``revoke`` only under `roles_exact`,
    and ``create_user`` only where an entry lists SQL Server databases. One list
    serves every unit, so it names what any of them may do."""
    desired = [user_apply.desired_for(config, binding) for binding in bindings]
    exact = any(one.exact for one in desired)
    users = ["create_user"] if any(one.databases for one in desired) else []
    # Only the entries that could declare a candidate on its own target: the
    # one that names it, and the predicates there.
    exact = exact or any(
        rule.roles_exact
        for one in candidates
        for rule in rules_for(config, one.target)
        if rule.is_user_apply_entry and (rule == one.named or rule.is_predicate)
    )
    return [
        "create",
        *users,
        "grant",
        *(["revoke"] if exact else []),
        "default_role",
        "attribute",
    ]


#: `SOPULI-20007`'s hint where `user apply`'s session refused it, by product
#: (#1770). The driver's own hint names the target's `admin:`, the account the
#: tool uses for its own work, but `user apply` connects as the run-as account,
#: which `run_as:` or `--as` names. A product `user apply` is not built on keeps
#: the driver's hint, which still says why the account was refused.
_RUN_AS_REFUSED_HINTS = {
    "postgresql": (
        "`user apply` connects as the run-as account, not the target's admin: name a "
        "role with CREATEROLE that is not a superuser in the target's `run_as:`, or "
        "with `--as`; 02-postgres-privileges.md section 9 has what it needs"
    ),
    "mysql": (
        "`user apply` connects as the run-as account, not the target's admin: name an "
        "account with CREATE USER that cannot use SYSTEM_USER, itself or through a role, "
        "in the target's `run_as:`, or with `--as`. SYSTEM_USER lets it change root's "
        "password; 02-mysql-privileges.md section 9 has what it needs"
    ),
}


def _plan_user_apply(
    connections: Sequence[sql_run.Connection],
    config: Config,
    bindings: Sequence[Binding],
    run: Invocation,
    *,
    personal: Sequence[user_apply.PersonalCandidate] = (),
) -> dict[str, user_apply.TargetPlan]:
    """Read and plan every account on every connected target, and refuse the
    whole run on any plan-time problem (UC-4 §4). ``personal`` are the
    personal accounts to read, each on its own target.

    A run-as login a target refuses stops the run here, exit 6, before any
    change (UC-4 §6). A target that could not be reached refuses a real run,
    exit 8, as in `sql run --write`; a dry run plans nothing there and reports
    its accounts as failed.
    """
    for one in connections:
        if one.login_refused or one.not_attempted:
            error = one.error
            raise AuthenticationError(
                f"the run-as login was refused on {one.target.name}"
                + (f": {error.message}" if error is not None else ""),
                code=None if error is None else error.code,
                hint="nothing was changed on any target; check the password and run it again",
            )
    unreached = [one for one in connections if one.session is None]
    if unreached and not run.dry_run:
        reasons = "; ".join(
            f"{one.target.name} ({one.error.message if one.error is not None else 'no session'})"
            for one in unreached
        )
        raise RefusedError(
            f"user apply needs every selected target connected, and these did not: {reasons}",
            hint="nothing was changed on any target; fix the connection, or leave the target "
            "out with a selector, and run it again",
        )
    # Each session's scope, then its cluster, before any account is read: a
    # PostgreSQL superuser is refused (SOPULI-20007), and so is a second target
    # on a cluster another reached (SOPULI-20008), as in the other commands.
    for one in connections:
        if one.session is not None:
            try:
                _claim(one.session, one.target.name, run, in_text=True)
            except DriverError as error:
                if error.code == ADMIN_REFUSED:
                    error.hint = _RUN_AS_REFUSED_HINTS.get(one.target.target.type, error.hint)
                raise
    declared = _declared_accounts(run)
    plans: dict[str, user_apply.TargetPlan] = {}
    # The documents the flags' hold read, each once, whole.
    read: dict[LockKey, Any] = {}
    # UC-2's reset records the personal hold read, each once, by path.
    records: dict[str, Any] = {}
    for one in connections:
        if one.session is None:
            continue
        name = one.target.name
        _refuse_role_rules_for_user_apply(one.session, config, one.target)
        plans[name] = user_apply.plan_target(
            one.session,
            config,
            name,
            one.target.target.type,
            [binding for binding in bindings if binding.target == name],
            declared=declared,
            personal=[one for one in personal if one.target == name],
            flags_held=lambda binding: _policy_flags_held(binding, config, run, read),
            personal_flags_held=lambda candidate: _reset_flags_held(
                candidate, config, run, records
            ),
        )
    user_apply.refuse_problems(list(plans.values()))
    for one in connections:
        location = encryption_required_at(one.target, config, run.resolved)
        if one.session is None or location is None:
            continue
        if any(account.creates for account in plans[one.target.name].accounts):
            refusal = _unencrypted(
                one.session.scope().encryption, target=one.target.name, location=location
            )
            if refusal is not None:
                raise refusal
    return plans


#: Where `user apply` asks each `role:` entry's question before it plans a
#: target, as UC-2's verbs do: every product of
#: :data:`EVERY_ACCOUNT_ROLE_TYPES`, MySQL and MariaDB (#1816) as SQL Server.
USER_APPLY_ROLE_QUESTION_TYPES = EVERY_ACCOUNT_ROLE_TYPES

#: The codes of a read MySQL or MariaDB refuses for want of SELECT.
_REFUSED_READ = frozenset({str(TABLE_ACCESS_DENIED), str(COLUMN_ACCESS_DENIED)})

#: What the run-as account needs where its read of the role tables is
#: refused, by product: the driver's own hint names the tool account's.
_RUN_AS_REFUSED_READ_HINTS = {
    MYSQL: MYSQL_RUN_AS_GRANT_HINT,
    MARIADB: MARIADB_RUN_AS_GRANT_HINT,
}

#: Why `user apply` cannot read a SQL Server `role:` entry: it connects as
#: the run-as login, not the tool login the driver's hint names.
_RUN_AS_ROLE_LOOKUP = (
    "a personal_accounts: entry's role: names a server role, and the run-as login "
    "cannot see every server role and which roles each role holds, so the logins the "
    "entry admits cannot be told: "
)

#: The fix for each cause the driver names in ``remedy``, said of the run-as
#: login (02-mssql-privileges.md §9).
_RUN_AS_ROLE_LOOKUP_FIXES = {
    ROLE_LOOKUP_REMEDY: "GRANT VIEW ANY DEFINITION to the run-as login",
    DENIED_SECURITY: "revoke the DENY of VIEW ANY SECURITY DEFINITION to the run-as login",
    PARTIAL_READ: (
        "revoke any DENY of VIEW DEFINITION to the run-as login, and run the command again"
    ),
}


def _run_as_role_lookup_hint(error: UnsupportedCapabilityError) -> str:
    """The hint for a SQL Server `role_lookup` refusal in `user apply`, by
    its cause, the driver's ``remedy``: the grant the run-as login lacks, a
    DENY that hides the roles from it, or a read to run again."""
    remedy = error.remedy or ROLE_LOOKUP_REMEDY
    fix = _RUN_AS_ROLE_LOOKUP_FIXES.get(remedy, _RUN_AS_ROLE_LOOKUP_FIXES[ROLE_LOOKUP_REMEDY])
    return f"{_RUN_AS_ROLE_LOOKUP}{fix} (02-mssql-privileges.md §9)"


def _refuse_role_rules_for_user_apply(session: Any, config: Config, target: ExpandedTarget) -> None:
    """Ask each `role:` entry's question before ``target`` is planned, as
    UC-2's verbs ask it (:func:`_refuse_mandatory_roles`), where the product
    is in :data:`USER_APPLY_ROLE_QUESTION_TYPES`. Only an entry `user apply`
    acts on is asked: its predicate admits the personal accounts the plan
    finds, and is the one an application account is checked against.

    A role every account holds is refused, exit 9, because the entry would
    admit every account on the server (invariant 5): on MySQL a mandatory
    role or one a mandatory role holds, on MariaDB a role ``PUBLIC`` reaches,
    and on SQL Server ``public``. On SQL Server a run-as login that cannot
    read the server roles is refused too, exit 5: every login would otherwise
    read as holding no user-defined server role, and no `role:` entry would
    admit it (invariant 4). On MySQL and MariaDB a read the server refuses
    keeps its error, with a hint that names the run-as account's grants.
    """
    if target.target.type not in USER_APPLY_ROLE_QUESTION_TYPES:
        return
    for rule in rules_for(config, target.name):
        if rule.role is None or not rule.is_user_apply_entry:
            continue
        try:
            session.resolve_role(rule.role)
        except UnsupportedCapabilityError as error:
            if target.target.type == MSSQL:
                error.hint = _run_as_role_lookup_hint(error)
            raise
        except DriverError as error:
            # The driver's hint names the tool account's grants; the read
            # here is the run-as account's.
            hint = _RUN_AS_REFUSED_READ_HINTS.get(target.target.type)
            if hint is not None and error.code in _REFUSED_READ:
                error.hint = hint
            raise


def _reset_flags_held(
    candidate: user_apply.PersonalCandidate,
    config: Config,
    run: Invocation,
    records: dict[str, Any],
) -> bool:
    """Whether UC-2's reset record of a personal SQL Server login holds its
    policy flags (UC-4 §7.5): an unseen reset turned the policy off and could
    not set the flags back, and the next reset sets them back itself, from
    the record.

    Asked as :func:`_policy_flags_held` is: during the plan, only for a login
    whose plan sets the flags, `--dry-run` included. Each record is read once
    for the run, into ``records``, never written, and nothing is locked.
    With no `reset_records:` block there is no record. A store that cannot be
    read refuses the run, and a record of the wrong shape refuses it, exit 1
    (:class:`~sopuli.policy_flags.PolicyFlagsUnreadableError`): it may be the
    only copy of the login's flags.
    """
    account = candidate.account
    (target,) = (one for one in config.expanded_targets if one.name == candidate.target)
    path = _record_paths(config, account, [target]).get(target.name)
    if path is None:
        return False
    if path not in records:
        journal = _reset_journal(run, config)
        if journal is None:
            raise InternalFaultError(
                f'target "{target.name}": the reset record of {account} cannot be read, '
                "and the run has no store for it",
                hint="this is a fault in sopuli: a `reset_records:` block opened no store",
            )
        stored = journal.read(path)
        records[path] = stored.data if stored is not None else None
    flags = reset_record.recorded_flags(records[path], target=target.name, path=path)
    return flags is not None


def _policy_flags_held(
    binding: Binding, config: Config, run: Invocation, read: dict[LockKey, Any]
) -> bool:
    """Whether the vault holds UC-1's record of the binding's SQL Server
    login's policy flags (UC-4 §7.5): a `creds apply` has its policy off for
    a password change, and sets the recorded flags back itself.

    Asked during the plan, only for an account whose plan sets the flags,
    `--dry-run` included. Its document is read once for the run, into
    ``read``, never written, and nothing is locked. A store that cannot be
    read refuses the run as for an account to create, and a record of the
    wrong shape refuses it, exit 1, before anything changes
    (:class:`~sopuli.policy_flags.PolicyFlagsUnreadableError`): it may be the
    only copy of the login's flags, and nothing here guesses at it. A binding
    with no vault document has no record.
    """
    if binding.secret is None or binding.vault is None:
        return False
    keys = [key for key in _document_keys([binding]) if key not in read]
    if keys:
        stores = _staged_stores(_stores_for({key.store for key in keys}, config, run=run), run)
        read.update(_read_documents(keys, stores, run=run))
    stored = _stored_document(binding, read)
    if stored is None:
        return False
    layout = stage_layout(binding.secret)
    return policy_flags.recorded(stored.data, layout, binding.target) is not None


def _user_apply_secrets(
    plans: Mapping[str, user_apply.TargetPlan], config: Config, run: Invocation
) -> tuple[dict[tuple[str, str], Secret], dict[tuple[str, str], str]]:
    """The vault's `current` for each application account to create, and a
    note for each one whose application has a `pending` staged (UC-4 §5.1).

    Keyed by target and account, ``upper()``. The vault is read, never
    written, and nothing is locked. An account with no `current` refuses the
    whole run, exit 1. A personal account reads nothing here (§5.2).
    """
    creating = [
        one.binding
        for plan in plans.values()
        for one in plan.accounts
        if one.creates and one.refusal is None and not one.personal
    ]
    if not creating:
        return {}, {}
    readable = [one for one in creating if one.secret is not None and one.vault is not None]
    keys = _document_keys(readable)
    documents: Mapping[LockKey, Any] = {}
    if keys:
        stores = _staged_stores(_stores_for({key.store for key in keys}, config, run=run), run)
        documents = _read_documents(keys, stores, run=run)
    secrets: dict[tuple[str, str], Secret] = {}
    notes: dict[tuple[str, str], str] = {}
    missing = []
    for binding in creating:
        stored = _stored_document(binding, documents) if binding in readable else None
        source = (
            None
            if stored is None or binding.secret is None
            else apply_states.source_for(stored.data, binding.secret, stage=CURRENT)
        )
        if source is None:
            missing.append(binding)
            continue
        key = (binding.target, binding.account.upper())
        secrets[key] = source.value
        if _has_pending(binding, documents):
            notes[key] = (
                f"{binding.account} on {binding.target}: a `pending` password is staged, and "
                "the account is created with `current`; run `sopuli creds apply` to finish "
                "the rotation"
            )
    user_apply.refuse_no_current(missing)
    return secrets, notes


@cli.group("report")
def report_group() -> None:
    """Read-only reports across the declared targets (UC-5).

    A report reads every account on each declared target, declared or not, and
    changes nothing. These are the only commands that list the accounts the
    config does not declare (invariant 5).
    """


@report_group.command("accounts")
@target_selector_options
@click.option(
    "--all",
    "show_all",
    is_flag=True,
    help="List every account, including the ones that passed every check.",
)
@global_options
def report_accounts_command(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    groups: tuple[str, ...],
    show_all: bool,
    run: Invocation,
) -> str:
    """Check every account on each target against the `reports:` rules.

    One table per target, problems first. A check ends as a problem, OK, not
    checked (the target cannot read the value truthfully, such as a common
    account's lock on a PDB), no rule (the config states nothing to compare), or
    not applicable (the product has no such thing, such as a profile on
    PostgreSQL). An account counts as OK only when every check had a rule and
    passed.

    Exit 0 when nothing is wrong, 1 when a target could not be reached, 3 when a
    check found a problem or a profile a rule or policy expects is missing on a
    target, and 4 when something could not be checked. An account
    the config does not declare is listed as information and never changes the
    exit code. It runs on Oracle, PostgreSQL, MySQL, MariaDB and SQL Server. On
    MariaDB the lock and the lifetime come from the optional view
    `sopuli.account_state`, and are not checked where the view is absent or
    cannot be used. On SQL Server a login's password lifetime is not checked
    where `CHECK_EXPIRATION` is on, and on Windows its failed-login limit is
    not checked where `CHECK_POLICY` is on, because the host's policy sets
    both.
    """
    document = run.document
    selection = selected(selectors, targets, (), groups, ())
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    reached = config.expanded_targets
    reports = [_report_target(target, run, config) for target in reached]
    rows = [row for report in reports for row in report.rows]
    unreachable, unsupported, refused = report_view.target_counts(reports)
    document.results = report_view.build_results(reports)
    document.finish(
        report_states.exit_code(
            rows,
            unreachable=unreachable,
            unsupported=unsupported,
            targets=len(reports),
            missing=[missing for report in reports for missing in report.missing],
            refused=refused,
        ),
        report_view.summarise(reports),
    )
    return report_view.render(reports, show_all=show_all)


def _role_key(role: str) -> str:
    """A MySQL or MariaDB role as the server tells roles apart: the name as
    written, and a host part, where there is one, without case."""
    name, at, host = role.rpartition("@")
    return f"{name}@{fold_mysql_host(host)}" if at else role


@dataclass(frozen=True)
class _RoleMembers:
    """What :func:`_personal_role_members` read: every member, and each role
    the target lacked the capability to resolve, with the refusal."""

    members: tuple[str, ...]
    unresolved: tuple[tuple[str, UnsupportedCapabilityError], ...] = ()

    def warn(self, run: Invocation, target: str, rows: Sequence[report_states.AccountRow]) -> None:
        """`SOPULI-W075` per unresolved role, where the report shows an
        undeclared account (#1478). Without the role's members, any undeclared
        account may be one, so any counts; a report of declared accounts alone
        has nothing the role could change. Called once the target's reads have
        all passed, so a target that fails later carries no warning about rows
        it does not show."""
        if not any(row.kind == report_states.UNDECLARED_KIND for row in rows):
            return
        for role, refused in self.unresolved:
            run.document.warn_in_text(role_not_resolved(target, role, refused))


def _personal_role_members(session: Any, config: Config, target: ExpandedTarget) -> _RoleMembers:
    """Every account a personal rule's `role:` admits on ``target`` (#1469).

    The same two reads `account list` makes (:func:`role_members`), so the
    report and the listing admit the same accounts: whether the role exists,
    then its members through any chain. A role that does not exist has
    no members, and the report says nothing about it, as it says nothing about
    a personal rule's `profile:` that names no profile (#1390). `account list`
    refuses both, because there the rule is the whole answer.

    Where the target lacks `role_lookup` (on Oracle, `SELECT ON DBA_ROLES`),
    the role is not resolved and its members show as undeclared, and the
    caller warns with `SOPULI-W075` (:meth:`_RoleMembers.warn`, #1478). The report still runs:
    a report that lacks a capability does not fail the target over it
    (invariant 4, #1376). Any other failure, such as
    two roles whose names differ only in case, is the target's read failure,
    as the survey's is: without the members the report cannot say which
    accounts the file declares, and listing them as undeclared would be a
    wrong answer rather than a missing one. That includes a role every
    account holds: on MySQL and MariaDB a mandatory role, or one ``PUBLIC``
    reaches, and on SQL Server ``public``, refused by its name even where
    the tool login cannot read the server roles (#1818). `account list`
    refuses it too (#1495); the target's finding is that refusal's own
    message.
    """
    # One resolution per role, however many rules name it, compared as the
    # config compares role names (#1465): by upper() on Oracle and PostgreSQL;
    # as written on MySQL and MariaDB, where role names are case-sensitive,
    # with a MySQL role's host part folded as the server compares it.
    exact = target.target.type in USER_AT_HOST_TYPES
    roles = {
        _role_key(rule.role) if exact else rule.role.upper(): rule.role
        for rule in rules_for(config, target.name)
        if rule.role
    }
    members: list[str] = []
    unresolved: list[tuple[str, UnsupportedCapabilityError]] = []
    for role in roles.values():
        try:
            found = role_members(session, role)
        except UnsupportedCapabilityError as refused:
            unresolved.append((role, refused))
            continue
        members.extend(found or ())
    return _RoleMembers(tuple(members), tuple(unresolved))


#: :attr:`_ReportSession.why` for a product the report is not written for.
_UNSUPPORTED = "unsupported"
#: :attr:`_ReportSession.why` for a target that refused the connection for a
#: capability it lacks, such as SQL Server's `strict_encryption` (#1555).
_REFUSED = "refused"


@dataclass(frozen=True)
class _ReportSession:
    """A report's session on one target, or why there is none.

    ``why`` is :data:`_UNSUPPORTED` or :data:`_REFUSED` for a target that is
    *not checked* rather than unreachable (UC-5 §3), and ``None`` for a
    session, or for a target that could not be reached."""

    session: Session | None
    error: Error | None = None
    why: str | None = None


def _open_report_session(target: ExpandedTarget, run: Invocation, config: Config) -> _ReportSession:
    """:func:`_open_session` for a `report` command. The one place a failure
    to open is sorted into another product, a capability the target lacks,
    or a target that could not be reached, so the three reports cannot
    disagree about it (#1586 review)."""
    try:
        return _ReportSession(_open_session(target, run, config))
    except DriverNotImplementedError as error:
        # Another product: refused before connecting.
        return _ReportSession(None, _finding(error), _UNSUPPORTED)
    except UnsupportedCapabilityError as error:
        # Such as SQL Server's `strict_encryption` on 2019 and 2022.
        return _ReportSession(None, _finding(error), _REFUSED)
    except Exception as error:  # noqa: BLE001 -- a per-target finding
        return _ReportSession(None, _finding(error))


def _report_target(
    target: ExpandedTarget, run: Invocation, config: Config
) -> report_view.TargetReport:
    """One target: survey its accounts on one connection, then evaluate them.

    A target that cannot be reached is one unreachable section and not a failed
    run: the report still covers the others (UC-5 §3). A product whose driver
    does not list this command in the registry never gets here: ``_open_session``
    refuses it first, and it is not checked. Oracle, PostgreSQL, MySQL, MariaDB
    and SQL Server list it.
    """
    session = None
    try:
        opened = _open_report_session(target, run, config)
        if opened.session is None:
            return report_view.TargetReport(
                target=target.name,
                error=opened.error,
                unsupported=opened.why == _UNSUPPORTED,
                refused=opened.why == _REFUSED,
            )
        session = opened.session
        if not isinstance(session, AccountSurvey):
            # The registry lets a product reach this command only once its
            # session implements the survey. One that does not anyway is not
            # written for this report: not checked there, never unreachable.
            missing = DriverError(
                f"{target.name}: this driver cannot survey its accounts and profiles"
            )
            return report_view.TargetReport(
                target=target.name, error=_finding(missing), unsupported=True
            )
        try:
            surveyed, profiles = session.survey_with_profiles()
            _warn_if_view_broken(run, target, session)
            roles = _personal_role_members(session, config, target)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            # Connected, then could not read: said as such, not as "could not
            # connect", though the target still gave no answer (exit 1).
            return report_view.TargetReport(
                target=target.name, error=_finding(error), read_failed=True
            )
        rows = report_states.evaluate(target.name, config, surveyed, role_members=roles.members)
        roles.warn(run, target.name, rows)
        return report_view.TargetReport(
            target=target.name,
            release=session.scope().release,
            read=len(surveyed),
            rows=rows,
            missing=report_states.missing_profiles(target.name, config, profiles),
        )
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


@report_group.command("privileges")
@target_selector_options
@click.option(
    "--account",
    "account",
    metavar="NAME",
    help="Show only this account. It may be one the config does not declare.",
)
@click.option("--detail", is_flag=True, help="List every privilege, with each role path.")
@click.option(
    "--public",
    "public",
    is_flag=True,
    help="Also list the grants to PUBLIC, once per target.",
)
@global_options
def report_privileges_command(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    groups: tuple[str, ...],
    account: str | None,
    detail: bool,
    public: bool,
    run: Invocation,
) -> str:
    """Show each account's effective privileges, through every role.

    For each account `report accounts` covers: its roles, its system privileges
    with where each comes from, and its object and column privileges as counts
    by privilege and object type. `--detail` lists every privilege with each
    role path. A privilege held through a role that is not a default role counts
    too, and is marked. The report judges nothing.

    Exit 0 when every part was read, 1 when a target could not be reached, and 4
    when a part could not be read, such as without the optional grant on
    Oracle's privilege views, or another database of a PostgreSQL cluster,
    which a target cannot see into and no other declared target connects to
    at the same host and port, MariaDB's global level, or on SQL Server a
    database the tool login cannot open, or a Windows login on a server with
    a group login. Oracle, PostgreSQL, MySQL, MariaDB and SQL Server can run
    this report.
    """
    document = run.document
    selection = selected(selectors, targets, (), groups, ())
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    reports = [
        _privileges_target(target, run, config, wanted=account, public=public)
        for target in config.expanded_targets
    ]
    accounts = [one for report in reports for one in report.accounts]
    unreachable, unsupported, refused = privileges_view.target_counts(reports)
    document.results = privileges_view.build_results(reports)
    document.finish(
        privilege_states.exit_code(
            accounts,
            unreachable=unreachable,
            unsupported=unsupported,
            targets=len(reports),
            unreadable=any(report.unreadable for report in reports),
            refused=refused,
        ),
        privileges_view.summarise(reports),
    )
    return privileges_view.render(reports, detail=detail)


def _wanted_rows(
    target: str,
    rows: Sequence[report_states.AccountRow],
    surveyed: Sequence[SurveyedAccount],
    wanted: str,
) -> tuple[report_states.AccountRow, ...]:
    """The one account ``--account`` names, by ``upper()``, as the selectors match.

    Also an account the accounts report leaves out, such as one Oracle maintains
    that no rule names: naming it on the command line asks for it. Empty where
    the target has no such account, which the view then says.
    """
    spelled = wanted.upper()
    found = tuple(
        row
        for row in rows
        if row.account.upper() == spelled and row.state != report_states.ACCOUNT_MISSING
    )
    if found:
        return found
    return tuple(
        report_states.undeclared_row(target, one) for one in surveyed if one.name.upper() == spelled
    )


def _privileges_target(
    target: ExpandedTarget,
    run: Invocation,
    config: Config,
    *,
    wanted: str | None,
    public: bool,
) -> privileges_view.TargetPrivileges:
    """One target: survey its accounts, then their privileges, on one connection."""
    session = None
    try:
        opened = _open_report_session(target, run, config)
        if opened.session is None:
            return privileges_view.TargetPrivileges(
                target=target.name,
                error=opened.error,
                unsupported=opened.why == _UNSUPPORTED,
                refused=opened.why == _REFUSED,
            )
        session = opened.session
        if not isinstance(session, AccountSurvey) or not isinstance(session, PrivilegeSurvey):
            missing = DriverError(f"{target.name}: this driver cannot survey its privileges")
            return privileges_view.TargetPrivileges(
                target=target.name, error=_finding(missing), unsupported=True
            )
        try:
            # The accounts `report accounts` reads, by the same protocol, so
            # the two reports never disagree about which accounts exist.
            surveyed, _profiles = session.survey_with_profiles()
            # A common account in a PDB stays: its grants made in the PDB are
            # read here, though its lock and limits are not (#1438).
            roles = _personal_role_members(session, config, target)
            rows = report_states.evaluate(
                target.name, config, surveyed, keep_kept_in_root=True, role_members=roles.members
            )
            absent = None
            if wanted is not None:
                rows = _wanted_rows(target.name, rows, surveyed, wanted)
                absent = None if rows else wanted
            names = [row.account for row in rows if row.state != report_states.ACCOUNT_MISSING]
            grants = session.survey_privileges(names, public=public)
            # The optional view of the global privileges: MariaDB's (#1483,
            # W074), and MySQL's partial revokes (#1502, W073).
            if isinstance(session, PrivilegeViewState):
                broken = session.privilege_view_broken()
                if broken is not None:
                    warning = (
                        account_state_view_broken(target.name, broken, product=MYSQL)
                        if target.target.type == MYSQL
                        else global_privileges_view_broken(target.name, broken)
                    )
                    run.document.warn_in_text(warning)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            return privileges_view.TargetPrivileges(
                target=target.name, error=_finding(error), read_failed=True
            )
        # After --account's narrowing: accounts the config declares, named
        # alone, get no warning about a role.
        roles.warn(run, target.name, rows)
        return privileges_view.TargetPrivileges(
            target=target.name,
            release=session.scope().release,
            accounts=privilege_states.per_account(target.name, rows, grants, public=public),
            # The declared targets, not only the selected ones (#1501).
            unreadable=grants.not_checked(covered_databases(target, run.config.expanded_targets)),
            absent=absent,
            product=target.target.type,
        )
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


@report_group.command("history")
@target_selector_options
@click.option(
    "--account",
    "account",
    metavar="NAME",
    help="Show only this account.",
)
@global_options
def report_history_command(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    groups: tuple[str, ...],
    account: str | None,
    run: Invocation,
) -> str:
    """Show when each managed password was rotated or reset, from the store.

    For each application account, every change of its own `rotated_at` stamp
    the store still keeps; for each personal account, every version of its
    reset record. Each history says where it starts and how many earlier
    versions are gone. The database's own date of the last password change is
    shown beside it and never compared. No password is read into the report.

    Exit 0 when every history was read, 1 when a target or a store gave no
    answer, and 4 when a history has a gap or the store keeps no versions.
    Oracle, PostgreSQL, MySQL, MariaDB and SQL Server can run it. The
    database's date comes from Oracle, MySQL and SQL Server, and on MariaDB
    from the optional view `sopuli.account_state`. PostgreSQL keeps none.
    Where there is no date, the report says why it is unknown.
    """
    document = run.document
    selection = selected(selectors, targets, (), groups, ())
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None
    config = binding_stores.complete(config, env=os.environ, estate=run.config)
    if account is not None:
        # A bare name names no MySQL or MariaDB account: refused before
        # anything connects, as every other `--account` is (invariant 4).
        _refuse_a_bare_mysql_name(account, config.expanded_targets)

    stores = _HistoryStores(config, run)
    reports = [
        _history_target(target, run, config, wanted=account, stores=stores)
        for target in config.expanded_targets
    ]
    histories = [one for report in reports for one in report.accounts]
    unreachable, unsupported, refused = history_view.target_counts(reports)
    document.results = history_view.build_results(reports)
    document.finish(
        history_states.exit_code(
            histories,
            unreachable=unreachable,
            unsupported=unsupported,
            targets=len(reports),
            unanswered=sum(len(report.failures) for report in reports),
            refused=refused,
        ),
        history_view.summarise(reports),
    )
    return history_view.render(reports)


def _history_fields(data: Any) -> Mapping[str, Any] | None:
    """Only what the history reads (:data:`~sopuli.report_history.HISTORY_FIELDS`),
    so no password, current or old, stays in memory for the run."""
    if not isinstance(data, Mapping):
        return None
    return {key: data[key] for key in history_states.HISTORY_FIELDS if key in data}


@dataclass(frozen=True)
class _SecretVersions:
    """What one path's versions gave, read once for every account in it.

    Each document holds only the history's fields. ``read_errors`` are the
    versions whose read failed, with why: the history counts each as a gap.
    """

    history: VersionHistory | None
    documents: Mapping[int, Any]
    versioning: bool
    native: bool = False
    latest: Any = None
    attributes: Mapping[str, Any] = field(default_factory=dict)
    read_errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class _LayoutRefused:
    """The native-staging adapter would not read the path: its layout changed,
    or the config cannot say it. The store answered; the history is not checked."""

    reason: str


_Read = _SecretVersions | _LayoutRefused | Error


@dataclass
class _HistoryStores:
    """The stores the report reads, each opened once, when first needed.

    Opened lazily, so a run that reads nothing from a store, such as one over
    another product's targets only, never dials it.
    """

    config: Config
    run: Invocation
    #: Opened, or why not, by name.
    opened: dict[str, SecretStore | Error] = field(default_factory=dict)
    #: The same stores through the native-staging adapter, as the UC-1 verbs
    #: read them. The reset records are read from :attr:`opened`: never native.
    staged: dict[str, SecretStore] = field(default_factory=dict)
    reads: dict[tuple[str, str], _Read] = field(default_factory=dict)

    def get(self, name: str, *, staged: bool) -> SecretStore | Error:
        if name not in self.opened:
            try:
                self.opened.update(_stores_for({name}, self.config, run=self.run))
            except Exception as failed:  # noqa: BLE001 -- that store's accounts say so
                self.opened[name] = _finding(failed)
        store = self.opened[name]
        if isinstance(store, Error) or not staged:
            return store
        if name not in self.staged:
            self.staged[name] = _staged_stores({name: store}, self.run)[name]
        return self.staged[name]


def _secret_versions(store: SecretStore, path: str) -> _SecretVersions:
    """Every readable version of ``path``, and what is needed to read it.

    A native-staging secret is read through the adapter once, which refuses a
    layout the config cannot say and gives the secret-level attributes; then
    its versions are read from the store itself, so each keeps its
    ``generated_at`` (UC-1 §3). A deleted or destroyed version is not asked
    for: the history counts it as gone or as a gap. A version whose read fails
    is left out with its reason, and the history counts it as a gap. When every
    read fails, the store gave no answer, and the first failure is raised.
    """
    native = isinstance(store, NativeStagedStore) and store.is_native(path)
    source: SecretStore = store
    attributes: Mapping[str, Any] = {}
    if isinstance(store, NativeStagedStore) and native:
        viewed = store.read(path)
        if viewed is not None:
            attributes = _history_fields(viewed.attributes) or {}
        source = store.inner
    versioning = VERSIONING in source.supports()
    if not versioning:
        latest = source.read(path)
        return _SecretVersions(None, {}, False, latest=_history_fields(latest and latest.data))
    history = source.versions(path)
    if history is None:
        # Unknown here, or held with no version listed, as OCI lists none of a
        # secret pending deletion. Only the latest read tells them apart.
        latest = source.read(path)
        return _SecretVersions(None, {}, True, latest=_history_fields(latest and latest.data))
    documents: dict[int, Any] = {}
    failures: list[Exception] = []
    errors: list[str] = []
    asked = 0
    for info in history.versions:
        if info.deleted or info.destroyed:
            continue
        asked += 1
        try:
            stored = source.read(path, version=info.version)
        except LayoutChangedError:
            raise
        except Exception as failed:  # noqa: BLE001 -- an unread version is a gap
            failures.append(failed)
            reason = f"a version read failed: {_finding(failed).message}"
            if reason not in errors:
                errors.append(reason)
            continue
        fields = _history_fields(stored.data) if stored is not None else None
        if fields is not None:
            documents[info.version] = fields
    if asked and len(failures) == asked:
        raise failures[0]
    return _SecretVersions(
        history,
        documents,
        True,
        native=native,
        attributes=attributes,
        read_errors=tuple(errors),
    )


def _read_once(stores: _HistoryStores, vault: str, path: str, *, raw: bool = False) -> _Read:
    key = (vault, path)
    if key not in stores.reads:
        source = stores.get(vault, staged=not raw)
        if isinstance(source, Error):
            stores.reads[key] = source
            return stores.reads[key]
        try:
            stores.reads[key] = _secret_versions(source, path)
        except LayoutChangedError as refused:
            stores.reads[key] = _LayoutRefused(str(refused))
        except Exception as error:  # noqa: BLE001 -- a per-account finding
            stores.reads[key] = _finding(error)
    return stores.reads[key]


def _history_target(
    target: ExpandedTarget,
    run: Invocation,
    config: Config,
    *,
    wanted: str | None,
    stores: _HistoryStores,
) -> history_view.TargetHistory:
    """One target: its managed accounts' histories, and the database's dates.

    A target of another product is refused before anything is read. The store
    is read first, and the database is connected to only when there are
    accounts to describe, so the session does not sit idle through the store
    reads. A target that cannot be reached still gets its histories, which
    come from the store, without the database's dates.
    """
    try:
        require_command(target.target, run.document.command)
    except DriverNotImplementedError as refused:
        return history_view.TargetHistory(
            target=target.name, error=_finding(refused), unsupported=True
        )

    product = target.target.type
    spelled = _account_key(wanted, product) if wanted is not None else None
    bindings = [
        one
        for one in config.bindings
        if one.target == target.name
        and (spelled is None or _account_key(one.account, product) == spelled)
    ]
    found, failures = _application_histories(target.name, bindings, stores)
    if wanted is None or not bindings:
        # An account is an application's or a person's, never both (#874), so
        # the records are not asked about an application account.
        more, lost = _personal_histories(target, config, stores, wanted)
        found.extend(more)
        failures.extend(lost)
    if wanted is not None and not found and not failures:
        # UC-5 §6: for an account the tool does not manage, only the
        # database's date is shown. Dropped below if the database has none.
        found = [
            history_states.AccountHistory(
                target.name,
                wanted,
                history_states.UNDECLARED,
                note=history_states.NOT_MANAGED,
            )
        ]

    session = None
    error: Error | None = None
    read_failed = refused_capability = False
    try:
        if found:
            opened = _open_report_session(target, run, config)
            if opened.why == _UNSUPPORTED:
                return history_view.TargetHistory(
                    target=target.name, error=opened.error, unsupported=True
                )
            # A refused target, such as SQL Server's under `strict_encryption`,
            # is not checked, and its store histories are still shown (#1555).
            session, error = opened.session, opened.error
            refused_capability = opened.why == _REFUSED

        release = None
        if session is not None:
            try:
                release = session.scope().db_version
                found = [_database_date(one, session) for one in found]
                _warn_if_view_broken(run, target, session)
            except Exception as failed:  # noqa: BLE001 -- a per-target finding
                error, read_failed = _finding(failed), True
        if error is not None:
            found = [_database_not_read(one) for one in found]
        absent = None
        if any(_missing_unmanaged(one) for one in found):
            found, absent = [one for one in found if not _missing_unmanaged(one)], wanted
        return history_view.TargetHistory(
            target=target.name,
            release=release,
            accounts=tuple(found),
            failures=tuple(failures),
            error=error,
            read_failed=read_failed,
            refused=refused_capability,
            absent=absent,
        )
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


def _account_key(account: str, product: str) -> object:
    """One value for every spelling of one account, as the config compares
    names (:func:`~sopuli.config.products.account_key`): ``upper()`` on Oracle,
    PostgreSQL and SQL Server, and on MySQL and MariaDB the user exactly and the host
    without case, because ``jdoe@%`` and ``JDOE@%`` are two accounts there."""
    return account_key(product)(account)


def _warn_if_view_broken(
    run: Invocation,
    target: ExpandedTarget,
    session: object,
) -> None:
    """`SOPULI-W073` where a target's optional view ``sopuli.account_state``
    exists and is not used (#1491, #1502). Each
    :class:`~sopuli.driver.survey.OptionalView` says so only for a view it
    read: MySQL's only after `report accounts`' survey has."""
    if not isinstance(session, OptionalView):
        return
    broken = session.view_broken()
    if broken is not None:
        run.document.warn_in_text(
            account_state_view_broken(target.name, broken, product=target.target.type)
        )


def _database_date(
    one: history_states.AccountHistory, session: Session
) -> history_states.AccountHistory:
    """``one`` with the database's date, or why there is none.

    The date is information (UC-5 §6), so a refusal the driver marks as about
    this account alone (:attr:`~sopuli.driver.protocol.DriverError.about_account`),
    such as a MySQL account on another plugin, becomes that account's reason and
    never the target's failure. Any other error is the target's, as before.
    """
    try:
        user = session.describe_user(one.account)
    except DriverError as refused:
        if not refused.about_account:
            raise
        return history_states.without_database(one, refused.message)
    return history_states.with_database(one, _with_view_date(session, user))


def _with_view_date(session: Any, user: UserState | None) -> UserState | None:
    """``user`` with the time of the last change from MariaDB's optional view,
    or why there is none, for `report history` and `account list`, so the
    two never disagree about one account (#1491, #1500). The date is in the
    view only, which `describe_user` does not read, so no verb acts on it.
    Only a :class:`~sopuli.driver.survey.StateView` has one."""
    if user is None or not isinstance(session, StateView):
        return user
    when, why = session.report_changed_at(user)
    return replace(user, password_changed_at=when, password_changed_unknown=why)


def _database_not_read(one: history_states.AccountHistory) -> history_states.AccountHistory:
    """``one``, *not checked* where the database's date is all it could have
    and that date was not read: never REPORT_OK (#1586 review).

    That is an account the tool does not manage, and a personal account with
    no `reset_records:` store, whose resets are not recorded. A row whose date
    was read before the target failed keeps it, with no reason added."""
    only_the_database = one.note in (history_states.NOT_MANAGED, history_states.NO_RESET_RECORDS)
    read = one.db_changed_at is not None or one.db_unknown is not None
    if not only_the_database or one.events or read:
        return one
    return replace(one, not_checked=(*one.not_checked, history_states.DATABASE_NOT_READ))


def _missing_unmanaged(one: history_states.AccountHistory) -> bool:
    """An account ``--account`` named, unmanaged, that the database lacks too."""
    return one.kind == history_states.UNDECLARED and one.db_unknown == history_states.NO_ACCOUNT


def _with_read_errors(
    found: history_states.AccountHistory, read: _SecretVersions
) -> history_states.AccountHistory:
    """``found``, saying why a version could not be read, where one could not."""
    if not read.read_errors:
        return found
    return replace(found, not_checked=(*found.not_checked, *read.read_errors))


def _application_histories(
    target: str,
    bindings: Sequence[Binding],
    stores: _HistoryStores,
) -> tuple[list[history_states.AccountHistory], list[history_view.StoreFailure]]:
    found: list[history_states.AccountHistory] = []
    failures: list[history_view.StoreFailure] = []
    for binding in bindings:
        kind = history_states.APPLICATION
        if binding.secret is None or binding.vault is None:
            found.append(
                history_states.AccountHistory(
                    target,
                    binding.account,
                    kind,
                    not_checked=("the config resolves no store for this account",),
                )
            )
            continue
        read = _read_once(stores, binding.vault, normalise_path(binding.secret.path))
        if isinstance(read, Error):
            failures.append(history_view.StoreFailure(binding.account, kind, read))
        elif isinstance(read, _LayoutRefused):
            found.append(
                history_states.AccountHistory(
                    target, binding.account, kind, not_checked=(read.reason,)
                )
            )
        elif read.native and read.history is not None:
            found.append(
                _with_read_errors(
                    history_states.native(
                        target, binding, read.history, read.documents, read.attributes
                    ),
                    read,
                )
            )
        else:
            found.append(
                _with_read_errors(
                    history_states.application(
                        target,
                        binding,
                        read.history,
                        read.documents,
                        versioning=read.versioning,
                        latest=read.latest,
                    ),
                    read,
                )
            )
    return found, failures


#: The account a records listing failure is reported against, where no rule
#: names one: the failure must still be said (#1401).
RESET_RECORDS = "reset records"


def _personal_histories(
    target: ExpandedTarget,
    config: Config,
    stores: _HistoryStores,
    wanted: str | None,
) -> tuple[list[history_states.AccountHistory], list[history_view.StoreFailure]]:
    """Every reset record under this target's prefix, and every personal
    account a rule names here, which has an empty history if it has no record.

    An account a predicate admits is listed only where it has a record:
    resolving the predicate would need the database. With ``--account``, a
    record's path is matched before it is read.
    """
    kind = history_states.PERSONAL
    product = target.target.type
    spelled = _account_key(wanted, product) if wanted is not None else None
    named = {
        _account_key(name, product): name
        for rule in rules_for(config, target.name)
        for name in rule.accounts
        if spelled is None or _account_key(name, product) == spelled
    }
    records = config.reset_records
    if records is None:
        # UC-5 §6: no record is written, so only the database's date is shown.
        return [
            history_states.AccountHistory(
                target.name, name, kind, note=history_states.NO_RESET_RECORDS
            )
            for name in named.values()
        ], []
    store = stores.get(records.vault, staged=False)
    if isinstance(store, Error):
        return [], _records_failed(named, store)
    try:
        paths = store.list(normalise_path(f"{records.prefix}/{target.name}"))
    except Exception as failed:  # noqa: BLE001 -- the records store gave no answer
        return [], _records_failed(named, _finding(failed))

    if wanted is not None:
        segment = reset_record.account_segment(wanted, product)
        paths = tuple(path for path in paths if path.rsplit("/", 1)[-1] == segment)
    # A record's path names its account only by segment, so a rule's names are
    # looked up by segment where a record does not name its account.
    by_segment = {reset_record.account_segment(name, product): name for name in named.values()}

    found: list[history_states.AccountHistory] = []
    failures: list[history_view.StoreFailure] = []
    seen: set[object] = set()
    for path in paths:
        read = _read_once(stores, records.vault, path, raw=True)
        name = _record_account(read, path, named=by_segment, product=product)
        seen.add(_account_key(name, product))
        if isinstance(read, Error):
            failures.append(history_view.StoreFailure(name, kind, read))
            continue
        if isinstance(read, _LayoutRefused):
            found.append(
                history_states.AccountHistory(target.name, name, kind, not_checked=(read.reason,))
            )
            continue
        found.append(
            _with_read_errors(
                history_states.personal(
                    target.name,
                    name,
                    read.history,
                    read.documents,
                    versioning=read.versioning,
                    latest=read.latest,
                ),
                read,
            )
        )
    found.extend(
        history_states.AccountHistory(target.name, name, kind, note="no reset record")
        for key, name in sorted(named.items(), key=lambda item: item[1])
        if key not in seen
    )
    return found, failures


def _records_failed(named: Mapping[object, str], error: Error) -> list[history_view.StoreFailure]:
    """The records store gave no answer: one failure per named account, or one
    for the records themselves where no rule names an account here."""
    accounts = list(named.values()) or [RESET_RECORDS]
    return [
        history_view.StoreFailure(account, history_states.PERSONAL, error) for account in accounts
    ]


def _record_account(read: _Read, path: str, *, named: Mapping[str, str], product: str) -> str:
    """The account a reset record is for, as its newest readable version says.

    Where no version says, the path's last segment, which
    :func:`~sopuli.reset_record.account_segment` wrote: the account a rule
    names with that segment, or, on Oracle and PostgreSQL, the segment in upper
    case. On MySQL and MariaDB the segment is kept as it is: its host is a
    token (``%`` written ``any``), which cannot be read back to one host. Only
    a record no version of which could be read lacks the field, and its
    history is *not checked* then anyway.
    """
    if isinstance(read, _SecretVersions):
        for document in [read.latest, *(read.documents[v] for v in sorted(read.documents))][::-1]:
            if isinstance(document, Mapping) and isinstance(document.get("account"), str):
                return str(document["account"])
    segment = path.rsplit("/", 1)[-1]
    if segment in named:
        return named[segment]
    return segment if product in USER_AT_HOST_TYPES else segment.upper()


@cli.group("creds")
def creds_group() -> None:
    """Manage application database account credentials."""


@creds_group.command("check")
@select_option
@click.option(
    "--include-previous",
    is_flag=True,
    help="Also ask whether the vault's previous password is still accepted.",
)
@click.option(
    "--lockout-margin",
    type=click.IntRange(0, 100),
    default=DEFAULT_MARGIN,
    show_default=True,
    help="Refuse to attempt a login within this many tries of the lockout limit.",
)
@click.option(
    "--method",
    type=click.Choice([VERIFY_LOGIN, VERIFY_HASH, VERIFY_BOTH]),
    default=VERIFY_LOGIN,
    show_default=True,
    help=(
        "login: log in as the account. hash: compare the stored 12C verifier, with "
        "no login. both: compare, then log in only if the comparison passed. "
        "hash and both are for Oracle only."
    ),
)
@global_options
def creds_check(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    include_previous: bool,
    lockout_margin: int,
    method: str,
    run: Invocation,
) -> str:
    """Check whether the vault's password works on each database.

    The command asks one question per account per target. It changes nothing:
    it writes nothing to the vault, issues no DDL and takes no lock. A check
    that runs every hour therefore never blocks a rotation.

    It exits 3 when a password has drifted, so a monitoring system can alert on
    drift alone. If any target gives no answer, for example because it cannot
    be reached, the run exits 1, even when another target has drifted. Exit 3
    would claim the check was complete. Alert on exit 1 as well as exit 3.

    `--method login`, the default, logs in as the account. On Oracle there are
    two more methods. `--method hash` compares the vault's password with the
    account's stored 12C verifier and does not log in, so it spends nothing
    against the lockout counter. It needs the optional `READ ON SYS.USER$`
    grant, which no account can hold on Autonomous Database. `--method both`
    compares first, and logs in only if the comparison passed, so it never
    tries a password that is already shown to be wrong.

    When `hash` or `both` cannot be used, the tool refuses the run with exit 5
    before it checks anything, and names the target. That happens when the
    grant is missing, when the account has no 12C verifier, or when the
    database character set cannot hold the password. The tool never falls back
    to `login`.

    A login can lock the account, and a locked account is worse than the drift
    this command looks for. So the command logs in to each target once per
    account per run, or twice with `--include-previous`, and never retries a
    wrong password. On Oracle, where the tool account holds `SELECT ON
    SYS.USER$`, it reads the failed-login counter just before each login, and
    refuses the login within `--lockout-margin` tries of the profile's limit.
    Without that grant the guard is unavailable: the row says so, and the
    check goes ahead. The same applies to a common account on a target that is
    not `CDB$ROOT`, because the root counts its failed logins. PostgreSQL has
    no failed-login lockout. On SQL Server the command logs in only where the
    host runs Linux, which locks no login. On a Windows host the lockout
    threshold cannot be read, so the run is refused with exit 5 before it
    checks anything, naming `lockout_threshold`.

    The command reads each account's status separately, so a locked account,
    an expired password and a missing account each get their own state. A
    login alone returns one Oracle error for an expired password, a locked
    account and a wrong password. Only the wrong password is drift, and
    reporting the other two as drift would send someone to rotate a password
    that works.
    """
    # --method hash rests on the register entry t-verifier in `docs/README.md`;
    # `docs/measurements.md` has the releases it was measured on. Markers live in
    # comments like this one rather than in the docstring, because this docstring IS
    # `creds check --help`, and a bookkeeping token in front of an operator would be
    # the same mistake as a debug string in a user-facing message.
    document = run.document

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    # C15's plan-time half (decision #250), before anything is planned: a
    # profile's `vault:` and SOPULI_VAULT are not consulted while bindings are
    # built, so this is the first moment a binding's store can be complete. The
    # refusal follows immediately because reading a credential is the whole
    # command -- invariant 4 wants it here and not partway through the estate.
    config = binding_stores.complete(config, env=os.environ, estate=run.config)
    binding_stores.refuse_unresolved(config, action="checking credentials")

    run = _with_estate_safety(run, config)
    plan = plan_builder.build(config, intent=["verify"])
    refuse_if_over_limit(run.resolved, plan.blast_radius, action="checking credentials")
    document.plan = plan.as_json(confirmation_required=False)
    # The events are no-ops outside `--output jsonl`, so none of this branches on
    # the mode.
    emitter = run.emitter()
    emitter.event(document, "plan.resolved", data=document.plan)

    stores = _staged_stores(
        _stores_for(
            {binding.vault for binding in config.bindings if binding.vault is not None},
            config,
            run=run,
        ),
        run,
    )
    by_target = {expanded.name: expanded for expanded in config.expanded_targets}

    if method != VERIFY_LOGIN:
        _refuse_uncomparable(by_target, config, run, stores=stores, previous=include_previous)
    if method != VERIFY_HASH:
        _refuse_unsafe_logins(by_target, config, run)

    rows: list[tuple[Binding, check_states.Outcome]] = []
    results: list[dict[str, Any]] = []
    # Collected beside `results` and by the same out-parameter idiom: one is what
    # a consumer reads and the other is what a person does, and both are filled
    # from one `grace_warning` call so they cannot disagree.
    notices: list[str] = []
    for target_name, bindings in _grouped(config.bindings).items():
        emitter.event(document, "target.started", target=target_name)
        done = len(results)
        rows.extend(
            _check_target(
                by_target[target_name],
                bindings,
                run,
                config,
                stores=stores,
                margin=lockout_margin,
                previous=include_previous,
                method=method,
                results=results,
                notices=notices,
            )
        )
        # Per target rather than per account: the accounts on one target share
        # one connection, so they finish together. What streams is the entries
        # this target just added, which are the document's own `results[]`
        # entries -- one shape, so §5's `target.finished` is a result by
        # construction rather than by a second serialiser keeping pace.
        for result in results[done:]:
            emitter.event(
                document,
                "target.finished",
                account=result["account"],
                target=result["target"],
                data=result,
            )

    document.results = results
    states = [outcome.state for _, outcome in rows]
    document.finish(check_states.exit_code_for(states), summarise(states))
    return "\n".join([render_plan(plan, noun="check"), "", render_check(rows, notices=notices)])


def _refuse_unsafe_logins(
    by_target: Mapping[str, ExpandedTarget], config: Config, run: Invocation
) -> None:
    """Refuse a login check on a target that cannot make one safely, before
    anything is checked (invariant 4).

    Only a product whose registry entry sets ``login_check_preflight`` is
    asked, with one more connection per target: SQL Server, where on a
    Windows host a wrong password counts toward a lockout threshold the tool
    cannot read (#1552). Asked only when the method makes a login. The first
    target that refuses ends the run with exit 5, naming the capability. A
    target that cannot be opened is passed over, as
    :func:`_refuse_uncomparable` passes it: the run reports it per target.

    The registry's flag is the one gate: a flagged product's session has the
    method, which a registry test holds, so a session without it raises
    rather than being checked unasked.
    """
    for target_name in _grouped(config.bindings):
        target = by_target[target_name]
        if not DRIVERS[target.target.type].login_check_preflight:
            continue
        try:
            session = _open_session(target, run, config)
        except Exception:  # noqa: BLE001 -- the run reports it, per target
            continue
        try:
            session.require_login_check()  # type: ignore[attr-defined]
        except UnsupportedCapabilityError:
            raise
        except DriverError:
            # The host could not be read, such as a dropped connection: the
            # run reports the target, as it does one it cannot open.
            continue
        finally:
            with suppress(Exception):
                session.close()


def _refuse_uncomparable(
    by_target: Mapping[str, ExpandedTarget],
    config: Config,
    run: Invocation,
    *,
    stores: Mapping[str, SecretStore],
    previous: bool,
) -> None:
    """Refuse an explicit ``--method hash`` or ``both`` before anything is checked.

    Invariant 4, and ``rotate --strategy``'s shape: every target is asked
    up front whether it can compare each account's password, and the first that
    cannot ends the run with exit 5 naming it. A refusal found on the fifth
    target of twenty, after four had already been checked, would be the generic
    mid-run error the invariant forbids.

    One more connection per target, made only under an explicit non-default
    method. **A target that cannot be reached is passed over** rather than
    refused here: the run that follows reports it as the ``ERROR`` row it always
    has, which is exit 1 and a finding, and an unreachable target says nothing
    about whether it could compare. A missing account or an empty ref is passed
    over for the same reason -- each is a state the run reports per account.

    **Every value the run will compare is asked about**, so under
    ``--include-previous`` the previous one too. One refusal is about the value
    rather than the account -- a character set that cannot hold it -- and a
    previous value it caught only after the current one had been checked would
    be an ``ERROR`` row and exit 1, the mid-run failure this exists to prevent.
    """
    for target_name, bindings in _grouped(config.bindings).items():
        target = by_target[target_name]
        session = None
        try:
            try:
                session = _open_session(target, run, config)
            except Exception:  # noqa: BLE001 -- the run reports it, per target
                continue
            for binding in bindings:
                values = [_stored_credential(binding, stores)]
                if previous:
                    values.append(_previous_stored(binding, stores))
                for stored in values:
                    if stored is not None:
                        session.require_verifier(binding.account, stored.value)
        finally:
            if session is not None:
                with suppress(Exception):
                    session.close()


def _grouped(bindings: Sequence[Binding]) -> dict[str, list[Binding]]:
    """Bindings by target, in estate order.

    One connection per target rather than one per binding. A target with six
    accounts in it is one login for this tool, not six -- and six would be six
    entries in that database's audit trail for one scheduled check.
    """
    grouped: dict[str, list[Binding]] = {}
    for binding in bindings:
        grouped.setdefault(binding.target, []).append(binding)
    return grouped


def _check_target(
    target: ExpandedTarget,
    bindings: Sequence[Binding],
    run: Invocation,
    config: Config,
    *,
    stores: Mapping[str, SecretStore],
    margin: int,
    previous: bool,
    method: str,
    results: list[dict[str, Any]],
    notices: list[str],
) -> list[tuple[Binding, check_states.Outcome]]:
    """Every account this run checks in one target, over one connection.

    **A target that cannot be reached is a finding, not a crash**, the same rule
    `doctor` follows: the point is to survey an estate and say which parts of it
    are unwell, so one dead listener must not end the run before the next target
    is tried. Every account bound to it gets an `ERROR` row carrying the vendor
    code and the server's own message, which is exit 1 rather than exit 3 --
    a broken check must not page whoever watches for drift.
    """
    started = time.monotonic()
    session = None
    try:
        try:
            session = _open_session(target, run, config)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            return _unreachable(bindings, error, results, duration=_elapsed(started))

        rows = []
        for binding in bindings:
            rows.append(
                _check_one(
                    binding,
                    session,
                    stores=stores,
                    margin=margin,
                    previous=previous,
                    method=method,
                    out=results,
                    notices=notices,
                )
            )
        return rows
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


def _unreachable(
    bindings: Sequence[Binding],
    error: Exception,
    results: list[dict[str, Any]],
    *,
    duration: int,
) -> list[tuple[Binding, check_states.Outcome]]:
    """One target's worth of `ERROR` rows, all carrying the same reason."""
    reported = _finding(error)
    rows = []
    for binding in bindings:
        outcome = check_states.Outcome(check_states.ERROR, reported.message)
        results.append(build_result(binding, outcome, duration_ms=duration, error=reported))
        rows.append((binding, outcome))
    return rows


def _check_one(
    binding: Binding,
    session: Any,
    *,
    stores: Mapping[str, SecretStore],
    margin: int,
    previous: bool,
    method: str,
    out: list[dict[str, Any]],
    notices: list[str],
) -> tuple[Binding, check_states.Outcome]:
    """One account in one target: read the vault, read the account, ask once.

    The account's state is read **before** the attempt and the attempt is made
    at most once. Both are UC-1 §7's mitigations rather than an ordering
    preference: the status read is what lets a locked account be reported as
    locked instead of as drift, and the driver re-reads the failed-login counter
    itself immediately before it tries, because a value carried from here would
    be a lockout guard computing on a number that has since moved.
    """
    started = time.monotonic()
    accepted: bool | None = None
    # Bound up front because the branch below may never reach a login at all -- a
    # missing account, no stored password, or a status that already settles the
    # answer. `None` there is the same "nothing was attempted" the rest of this
    # function already means by it.
    verification: VerifyResult | None = None
    # Bound before the `try` for the error path's sake: an account read before a
    # later step failed is still an account that was read.
    user: UserState | None = None
    try:
        stored = _stored_credential(binding, stores)
        user = session.describe_user(binding.account)
        # Nothing to try, or nothing that should be tried. Written as a
        # disjunction rather than behind one predicate so that the two `None`
        # checks narrow for the branch below -- and read in the order they
        # matter: no account, no stored password, or an account whose status
        # already settles the answer.
        # Status settles a `login` without trying, because a login would be
        # refused by the lock and could not tell a right password from a wrong
        # one. A comparison is not refused by anything, so `hash` and `both` still
        # make it, and the account is still reported LOCKED or EXPIRED -- with what
        # the comparison found beside it (UC-1 §7).
        settled = user is not None and method == VERIFY_LOGIN and _settled_by_status(user)
        if user is None or stored is None or settled:
            outcome = check_states.decide(user, None)
            if stored is None and user is not None and not _settled_by_status(user):
                outcome = check_states.Outcome(
                    check_states.UNVERIFIABLE, _nothing_to_compare(binding, stores)
                )
        else:
            # `attempts` is the budget this run intends against this account, and
            # it is declared up front rather than counted afterwards: mitigation
            # 1 is a budget per account per *run*, so `--include-previous`
            # must reserve both against the lockout guard before spending the
            # first. Asking per value checked would quietly double the spend on
            # the counter the guard exists to protect.
            budget = 2 if previous else 1
            verification = session.verify_password(
                user.name,
                stored.value,
                method=method,
                lockout_margin=margin,
                attempts=budget,
                for_check=True,
            )
            outcome = check_states.decide(user, verification, version=stored.version)
            if previous:
                accepted = _previous_accepted(
                    binding,
                    user,
                    session,
                    stores=stores,
                    margin=margin,
                    budget=budget,
                    method=method,
                )
    except Exception as error:  # noqa: BLE001 -- a per-account finding
        reported = _finding(error)
        outcome = check_states.Outcome(check_states.ERROR, reported.message)
        # What the database said before the failure still stands. A login that
        # raised says nothing about the account's age or its grace period, and
        # dropping them would leave `password_age_days` missing with neither the
        # value nor W021's reason for its absence (decision #386).
        out.append(
            build_result(
                binding,
                outcome,
                age_days=check_states.password_age_days(
                    None if user is None else user.password_changed_at
                ),
                duration_ms=_elapsed(started),
                error=reported,
                warnings=_result_warnings(
                    check_states.grace_warning(user),
                    None,
                    None if user is None else user.password_changed_unknown,
                ),
            )
        )
        return binding, outcome

    # One call, two channels: `results[].warnings[]` for a consumer and a line
    # under the table for a person. Computing it twice is how they would come to
    # disagree about one window.
    grace = check_states.grace_warning(user)
    if grace is not None:
        notices.append(_account_notice(binding, grace))

    # What the *server* said on a login that worked, which is a different source
    # from the status column above and is reported beside it rather than folded into
    # it. On a grace-period account both fire, and that is the intended shape: the
    # second is the server's own words for the first.
    server = None if verification is None else verification.warning
    if server is not None:
        notices.append(_account_notice(binding, server))

    out.append(
        build_result(
            binding,
            outcome,
            version=None if stored is None else stored.version,
            stage=None if stored is None else stored.stage,
            age_days=check_states.password_age_days(
                None if user is None else user.password_changed_at
            ),
            duration_ms=_elapsed(started),
            previous_accepted=accepted,
            warnings=_result_warnings(
                grace, server, None if user is None else user.password_changed_unknown
            ),
        )
    )
    return binding, outcome


def _result_warnings(
    grace: str | None, server: str | None, changed_unknown: str | None = None
) -> tuple[tuple[str, str], ...]:
    """The coded entries for one account's ``results[].warnings[]``.

    Order is the order they were learned: the account's state is read before the
    login is attempted, and on a run where the lockout guard declined there is no
    server entry at all. ``changed_unknown`` is read with that state, so it sits
    beside the grace period rather than after the login.
    """
    found = []
    if grace is not None:
        found.append((PASSWORD_GRACE_PERIOD, grace))
    if changed_unknown is not None:
        found.append((PASSWORD_CHANGE_DATE_UNKNOWN, changed_unknown))
    if server is not None:
        found.append((LOGIN_WARNING, server))
    return tuple(found)


def _account_notice(binding: Binding, message: str) -> str:
    """A finding about one account, addressed to a person rather than a consumer.

    Not named for any one of them: the grace period and the server's own login
    warning both want the same line under the same table.

    The document keeps the account and target in fields of their own; a line
    under a table has to carry them itself, because it is read next to other
    accounts' lines and not next to its own row.
    """
    return f"{binding.account} on {binding.target}: {message}"


def _previous_accepted(
    binding: Binding,
    user: UserState,
    session: Any,
    *,
    stores: Mapping[str, SecretStore],
    margin: int,
    budget: int,
    method: str,
) -> bool | None:
    """Whether the vault's *previous* password still authenticates.

    The question `--include-previous` exists for, and it is worth asking for two
    different reasons: during a rollover window the answer is expected to be yes
    and confirms the window is real, and outside one a yes means an old
    credential is still live -- which is a finding, because anything still
    holding it can still get in.

    ``None`` when there is no previous password to try, which is the ordinary
    state of a credential that has never been rotated. That is reported as null
    rather than false: "we asked and it was refused" and "there was nothing to
    ask about" are different answers, and the schema types the field nullable
    for exactly that reason.

    Does **not** change the state. A live previous password is information about
    the estate, not a disagreement between the vault and the database, and
    folding it into `DRIFT` would page somebody over a credential that is doing
    what a rollover window is supposed to make it do.
    """
    stored = _previous_stored(binding, stores)
    if stored is None:
        return None
    result = session.verify_password(
        user.name,
        stored.value,
        method=method,
        lockout_margin=margin,
        attempts=budget,
        for_check=True,
    )
    # A declined or unavailable attempt is not a "no": it is the absence of an
    # answer, and the guard that declined it has already been reported on the
    # first attempt's `lockout_margin_hit`.
    if result.result not in (PASS, FAIL):
        return None
    return bool(result.result == PASS)


def _previous_stored(binding: Binding, stores: Mapping[str, SecretStore]) -> Any:
    """The vault's ``previous`` value for ``binding``, or ``None`` where there is none."""
    ref = binding.secret
    if ref is None or binding.vault is None:
        return None
    return read_secret(stores[binding.vault], replace(ref, stage=PREVIOUS))


def _nothing_to_compare(binding: Binding, stores: Mapping[str, SecretStore]) -> str:
    """Why this account could not be checked, when the vault side came back empty.

    Four different situations reach one ``None`` from
    :func:`_stored_credential`, and they send an operator to four different
    places. Saying "the vault holds no password at this ref" for all of them
    would name a ref that, in two of them, does not exist, and in a third send
    them looking for a wrong path when a password is staged there (#1328).

    A binding with no ref at all is not a fault: §3 makes ``secret`` optional,
    and an application that declares none is the ordinary shape of a config that
    only ever runs `doctor`.

    **`pending` is read only for the message.** `check` compares against
    `current` by design, and a staged password is not what applications fetch.
    The read is made only on this path, where `current` came back empty, and
    only for a ref that names no stage or version of its own.
    """
    if binding.secret is None:
        return "this account is declared with no secret ref, so there is nothing to compare"
    if binding.vault is None:
        return "no store is named for this ref, so there is nowhere to read it from"
    ref = binding.secret
    if ref.stage is None and ref.version is None:
        try:
            staged = read_secret(stores[binding.vault], replace(ref, stage=PENDING))
        except Exception as error:  # noqa: BLE001 -- the read is for the message only
            # Said, not swallowed: "holds no password" alone would send the
            # operator to the config, which is what #1328 is about.
            return (
                f"`current` is empty at {binding.secret}, and `pending` could not be read "
                f"({type(error).__name__})"
            )
        if staged is not None:
            return (
                "`current` is empty and a password is staged in `pending`; `creds apply` "
                "promotes it once every target confirms"
            )
    return f"the vault holds no password at {binding.secret}"


def _settled_by_status(user: UserState) -> bool:
    """Whether the account's own status already answers the question.

    A locked account and an expired password are both answered by the status
    rather than by the credential: a login would be refused by the lock, so it
    could not tell a right password from a wrong one, and it would spend a
    failed login finding that out. UC-1 §7's mitigation 6 reads status
    separately precisely so these are *reported* rather than *probed* -- and
    attempting anyway is the harm §7 exists to prevent, reached by a different
    route from the one it warns about.

    :func:`sopuli.check.decide` makes the same judgement about what to *report*.
    This is the half about what to *do*, and the two are deliberately apart: one
    is a pure decision over values, the other is the thing that stops a network
    call happening.
    """
    return user.locked or user.expired


def _stored_credential(binding: Binding, stores: Mapping[str, SecretStore]) -> StoredSecret | None:
    """The password this binding says to check, or ``None`` where there is none.

    A binding with no ref is not an error here -- §3 makes `secret` optional --
    and neither is a ref pointing at a document that does not exist yet. Both
    are "there is nothing to compare against", which the caller reports as
    `UNVERIFIABLE` with the reason rather than as a failure: a credential that
    has never been written is a real state of a new application, and it is not
    the same thing as a database that rejected a password.
    """
    if binding.secret is None or binding.vault is None:
        return None
    return read_secret(stores[binding.vault], binding.secret)


@creds_group.command("generate")
@select_option
@click.option("--policy", "policy_name", metavar="NAME", help="Override the policy to draw from.")
@click.option(
    "--from-stdin",
    is_flag=True,
    help=(
        "Read one password from a piped stdin instead of generating. Applies to every "
        "selected account. Refused when stdin is a terminal."
    ),
)
@click.option(
    "--no-policy-check",
    is_flag=True,
    help="Accept a supplied password that violates the policy. Recorded in the audit event.",
)
@click.option(
    "--offline",
    is_flag=True,
    default=False,
    help="Do not connect to any target to read password constraints. Draw from the policy alone.",
)
@click.option(
    "--promote",
    is_flag=True,
    default=False,
    help="Write straight to `current` instead of staging. Sets nothing on a database.",
)
@click.option(
    "--overwrite-current",
    "overwrite",
    is_flag=True,
    default=False,
    help="Authorise replacing a `current` that already exists. Required wherever one does.",
)
@click.option(
    "--overwrite-pending",
    "discard",
    is_flag=True,
    default=False,
    help="Authorise discarding a `pending` that is already staged. Required wherever one is.",
)
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Required where `safety.confirm_environments` applies.",
)
@global_options
def creds_generate(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    policy_name: str | None,
    from_stdin: bool,
    no_policy_check: bool,
    offline: bool,
    promote: bool,
    overwrite: bool,
    discard: bool,
    confirm: bool,
    run: Invocation,
) -> str:
    """Draw a new password from the policy and stage it in the vault.

    The command reads each database and never changes it. It opens one
    connection per selected target to ask how long a password may be, in that
    database's own character set, and draws a password that fits the strictest
    answer. If a target cannot be reached, the policy's length applies instead,
    and the output says which of the two the run used. `--offline` asks no
    target, for an estate that is down on purpose. Reading the databases does
    not move the advisory lock: it is in the vault, as for every command.

    Staging is separate from applying. An operator can prepare a password, get
    a change window approved, and apply it later, and each half can be retried
    on its own. Nothing uses the new password until `sopuli creds apply` sets
    it on the databases and promotes it.

    `--promote` writes the password to `current` instead of `pending`. It is for
    the first adoption of an account that already exists and whose password is
    not in the vault. Applications read `current`, so replacing an existing
    `current` before any database has the new password breaks them. The
    command therefore refuses to replace one at plan time, and names the
    accounts, unless `--overwrite-current` is given. The old `current` moves to
    `previous` in the same write. Any `pending` is cleared, because the next
    `creds apply` would otherwise prefer it to the promoted password.

    The command never discards a staged `pending` unless asked. If a selected
    account already has one, it refuses at plan time and names the accounts;
    `creds apply` finishes that rotation. `--overwrite-pending` allows the new
    draw to replace it, for a staged password that nobody should use.
    `--promote` clears `pending` too, so it also needs this flag. The reason
    for the refusal: an `apply` may be setting that password on a database now,
    and if the vault no longer held it, nobody would have the database's
    password.

    A second run with `--overwrite-pending` replaces the staged password and
    reports a change. Drawing a random password has no target state to converge
    on, so this command is not idempotent. The output warns that it replaced a
    staged password, because anything that already read the old one now holds
    a stale value.

    When several accounts share one secret document, which is the default
    layout, their passwords go in one compare-and-set write under one lock.
    Each account still gets its own password.

    The command never retries a compare-and-set conflict. It holds the lock, so
    a conflict means something outside this tool wrote to the document. Reading
    it again and writing over it would change fields of accounts that nobody
    selected.

    `--from-stdin` reads one password from stdin and stages it for every
    selected account. It is for a migration, or for a system that dictates the
    password. The tool checks it with the same rules it draws a password by,
    and treats the policy's length as a minimum, not an exact length.
    """
    # Why a second run is outside invariant 9 rather than an exception to it:
    # decision #254 and H7. Why it needs `--overwrite-pending`: #769. They are
    # cited here and not in the docstring, because the docstring is
    # `creds generate --help`.
    document = run.document
    if from_stdin:
        # A usage error, so it comes before anything the selection decides:
        # before a plan is printed or a confirmation is asked, and whether or
        # not the selection has anything to stage (#862).
        _refuse_terminal_stdin()
    refuse_if_readonly(
        run.resolved, action="promoting a password" if promote else "staging a password"
    )

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    config = binding_stores.complete(config, env=os.environ, estate=run.config)
    binding_stores.refuse_unresolved(
        config, action="promoting a password" if promote else "staging a password"
    )

    action = "promoting a password" if promote else "staging a password"
    run = _with_estate_safety(run, config)
    refuse_if_readonly(run.resolved, action=action, estate=config)
    plan = plan_builder.build(
        config, intent=["generate", "vault_promote" if promote else "vault_write_pending"]
    )
    refuse_if_over_limit(run.resolved, plan.blast_radius, action=action)
    bindings = [binding for binding in config.bindings if binding.secret is not None]
    # With nothing to stage there is nothing to ask about or to refuse.
    asks = False
    demand = None
    if bindings:
        asks = _asks_environments(plan, run)
        # A run nobody can answer is refused before any login (#1261). The plan
        # is printed later, once the read has filled in its stages.
        demand = _refuse_unconfirmable(
            plan, run, action=action, confirmed=confirm, noun="generation", show=False
        )

    # **The run reads before it plans**, which is why the stores open here
    # rather than after the `--dry-run` return. The refusals are plan-time ones
    # (invariant 4), and the plan itself has to say which accounts already have
    # a `pending`, and under `--promote` which would be seeded and which
    # replaced. A preview that could not tell those apart would be a preview of
    # the wrong question. The read comes before `plan.resolved`, so the event
    # and the document carry the same plan. The plan is recorded first
    # with every stage `unknown`, so a store that cannot be opened still leaves
    # the plan to print, and the document does not claim a read that never ran.
    keyed = [
        (binding, key) for binding in bindings if (key := staging.document_key(binding)) is not None
    ]
    keys = list(dict.fromkeys(key for _, key in keyed))
    _record_plan(
        _with_stages(plan, keyed, {}, promote=promote),
        run,
        noun="generation",
        confirmation_required=asks,
    )
    stores = _staged_stores(
        _stores_for({key.store for key in keys}, config, run=run),
        run,
    )
    found, unread = _plan_documents(keys, stores)
    # One write per document: a stage, or a new current, which native staging
    # stages and then promotes.
    _plan_version_limits(keys, stores, run, adds=lambda key: 1, refuse=True)
    plan = _with_stages(plan, keyed, found, promote=promote)
    _record_plan(plan, run, noun="generation", confirmation_required=asks)
    # No-ops outside `--output jsonl`.
    emitter = run.emitter()
    emitter.event(document, "plan.resolved", data=document.plan)

    if not bindings:
        document.finish(ExitCode.SUCCESS, Summary())
        return render_plan(plan, noun="generation") + "\n\nnothing to stage"

    # Before the constraint reading, whose login to a target with
    # `auth: prompt` asks for a password (invariant 8).
    if demand is not None:
        _show_plan(plan, run, noun="generation")
    supplied = _password_from_stdin() if from_stdin else None
    # Every target that shares a password, a target the selectors left out
    # included (#1351). Their fixed limits are known from the config, so a
    # policy that cannot be drawn under them is refused here, before any target
    # login (invariant 4), and nothing is drawn. Not a supplied password: it is
    # checked once, after the reading, so one refusal names every violation.
    estate = _declared_estate(run.config)
    if supplied is None:
        for binding in bindings:
            _require_drawable(binding, config, estate=estate, name=policy_name)
    staged_on = _targets_of(config, bindings)
    limits, unanswered, reserved = _constraints_for(
        bindings, run, config, offline=offline, fixed=_product_limits(staged_on)
    )
    document.constraints = build_constraints(limits, unanswered)
    notices = constraint_diagnostics(limits, supplied=supplied is not None)
    document.diagnostics.extend(notices)
    if document.constraints is not None:
        # The section whole, once, as soon as it exists -- `plan.resolved`'s
        # arrangement. Per target would strand the estate-wide fields,
        # `strictest_target` and `character_set`, which belong to no one target
        # and which a consumer would otherwise have to recompute. The notes the
        # reading produced go out ahead of it as `diagnostic` events.
        emitter.event(document, "constraints.resolved", data=document.constraints)
    # Once per password, not per binding: an account on several targets that
    # share its ref is one password (`sopuli.generate`'s docstring).
    # `_candidate` adds every product the password is staged for, a target the
    # selectors left out included, so a driver that refuses it on one of them
    # is not waived for the others (#1327, #1351).
    candidates = staging.draw_once(
        bindings,
        lambda binding: _candidate(
            binding,
            config,
            estate=estate,
            name=policy_name,
            supplied=supplied,
            enforce=not no_policy_check,
            readings=limits.bounds,
        ),
    )
    candidates, skipped = _split_reserved(candidates, reserved)
    writes = staging.group(candidates)
    names = {write.key.store for write in writes}
    # Every refusal the reads decide comes before the question, so a yes is
    # not followed by "rerun with a flag" (#1261).
    held, staged_over = _generate_holders(
        writes, found, promote=promote, discard=discard, overwrite=overwrite, run=run
    )
    _ask_environments(plan, run, demand, action=action, noun="generation")
    if demand is not None:
        # An answer can take minutes, and the gates must refuse over a
        # `pending` staged meanwhile, not leave it to the check under the lock.
        # The plan keeps what it said before the question.
        found, unread = _plan_documents(keys, stores)
        _plan_version_limits(keys, stores, run, adds=lambda key: 1, refuse=True)
        held, staged_over = _generate_holders(
            writes, found, promote=promote, discard=discard, overwrite=overwrite, run=run
        )

    # Between the plan and the write table, which is where they answer the
    # question the plan raises: it says which targets are in scope, and these say
    # what those targets said about a password. Both absent under `--offline`,
    # where nothing was asked -- and where there is nothing to ask about there is
    # nothing to be told, so the notes cannot appear without the line.
    #
    # **The notes are rendered rather than left in `diagnostics[]`.** A run-level
    # warning is invisible to somebody reading a terminal -- the emitter prints
    # the command's text, not the document -- and a verify function reported only
    # in JSON is reported to nobody who ran this by hand. The same block `check`
    # and `config validate` print, for the same reason: a warning that cannot be
    # seen in the default output is not surfaced.
    read = render_constraints(limits, unanswered)
    lines = [render_plan(plan, noun="generation"), ""]
    if read is not None:
        # `SOPULI-W015` is deliberately not among them: the line above already
        # says the estate was not read, in plainer words and in both of the
        # shapes that code covers. The code exists so a JSON consumer can branch
        # on it, and printing the sentence twice under a heading that says
        # "notes" would teach a reader that the block repeats itself.
        # `SOPULI-W067` likewise: the line names the product limits.
        told = [
            one.message
            for one in notices
            if one.code not in (CONSTRAINTS_UNREAD, PRODUCT_LIMIT_USED)
        ]
        lines.extend([read, *render_notices(told), ""])
    table = (
        render_promotion_table(writes, held)
        if promote
        else render_write_table(writes, stage=PENDING)
    )
    if staged_over:
        table.extend(["", _staged_note(staged_over, authorised=discard)])
    for key in (write.key for write in writes if write.key not in found):
        table.extend(["", _unread_note(key, unread.get(key))])
    if skipped:
        # Before the write, so a preview shows it too: these accounts are in
        # the plan, and nothing will be staged for them.
        table.extend(["", "not staged, because no run could apply it:"])
        table.extend(
            f"  {candidate.binding.account} on {candidate.binding.target}: {detail}"
            for candidate, detail in skipped
        )
    header = "\n".join([*lines, *table])
    if run.dry_run:
        # Invariant 8: print the plan, write nothing, take no lock. No `results`
        # either -- `plan` already says what would happen, at the same grain, and
        # a second vocabulary for "would have" would be a state nobody can act on.
        document.finish(ExitCode.SUCCESS, Summary(total=len(candidates) + len(skipped)))
        return f"{header}\n\nnothing was written (--dry-run)"

    manager = LockManager(
        stores={name: _lockable(name, config, stores) for name in names},
        correlation_id=document.correlation_id,
        command="creds generate",
        selection=describe_selection(selection),
        break_expired=_break_expired(run),
        observer=_lock_events(run),
    )

    results: list[dict[str, Any]] = []
    rows: list[tuple[Candidate, str, str]] = []
    stolen: LockStolenError | None = None
    try:
        with manager.holding([write.key for write in writes]):
            for write in writes:
                # The fence, before the write rather than after the lock (UC-1
                # §8). The window it guards is small here -- acquire, read,
                # write -- but "small" is not a property the next change to this
                # loop preserves, and a staged password written under somebody
                # else's lock is one the run that holds it will promote.
                try:
                    manager.check(write.key)
                except LockStolenError as lost:
                    stolen = lost
                    break
                rows.extend(
                    _promote_document(
                        write,
                        stores[write.key.store],
                        authorised=overwrite,
                        discard=discard,
                        out=results,
                        run=run,
                    )
                    if promote
                    else _stage(
                        write, stores[write.key.store], discard=discard, out=results, run=run
                    )
                )
    except LockDeniedError as denied:
        _record_locks(document, manager, denied=denied)
        emitter.event(document, "lock.denied", data=denied_entry(denied))
        raise

    _record_locks(document, manager)
    written = bool(rows)
    # Each skipped account as its own row, unchanged, with the reason: the plan
    # named it, and a result that left it out would leave the reader to work out
    # why it was never staged (#1174). `REFUSED` where the operator named the
    # account, as `creds apply` reports it: they asked for something the tool
    # will not do, and the run must not exit 0 over it.
    for candidate, detail in skipped:
        state = (
            apply_states.REFUSED
            if selection.names(candidate.binding.account)
            else apply_states.SKIPPED
        )
        results.append(
            build_generate_result(
                candidate,
                state=state,
                stage=CURRENT if promote else PENDING,
                changed=False,
                detail=detail,
            )
        )
        rows.append((candidate, state, detail))
    document.results = results
    _stream_results(run)
    states = [state for _, state, _ in rows]
    if stolen is not None:
        # The same split `creds apply` makes, for the same reason: 7 asserts
        # nothing happened, which is a lie once a document has been staged.
        # Only a write counts: a skipped row is not one.
        document.diagnostics.append(
            Diagnostic(level="error", message=stolen.message, code=LOCK_LOST)
        )
        document.finish(
            ExitCode.PARTIAL if written else ExitCode.LOCK_HELD, summarise_generate(states)
        )
        body = f"{header}\n\n{render_generate(rows)}\n\n{stolen}"
        return "\n".join([body, *render_notices(_lock_notices(manager))])

    document.finish(
        ExitCode.FAILURE if FAILED in states else ExitCode.SUCCESS,
        summarise_generate(states),
    )
    return "\n".join(
        [f"{header}\n\n{render_generate(rows)}", *render_notices(_lock_notices(manager))]
    )


def _lockable(name: str, config: Config, stores: Mapping[str, SecretStore]) -> LockableStore:
    """One already-opened store, paired with the locking policy declared for it.

    Reuses the connection `_stores_for` made rather than dialling again: a store
    is a client, and a run that authenticated once to write should not
    authenticate a second time to lock the thing it is writing.

    `locking` travels beside the client rather than being re-read later, which is
    :class:`~sopuli.lock.manager.LockableStore`'s own rule -- a command must not
    be able to disagree with what `config show` displayed about the same store.
    """
    locking = next(vault.locking for vault in config.vaults if vault.name == name)
    return LockableStore(store=stores[name], locking=locking)


def _candidate(
    binding: Binding,
    config: Config,
    *,
    estate: Config,
    name: str | None,
    supplied: Secret | None,
    enforce: bool,
    readings: Sequence[tuple[str, ByteLimit]] = (),
    products: frozenset[str] | None = None,
) -> Candidate:
    """One account's password, drawn or validated against its policy.

    Resolved per binding rather than once for the run, because a selection
    spanning two applications with different policies is the ordinary case. Only
    `--policy` is global, and it is applied by overriding the binding's own name
    before the file's chain is consulted -- so it wins over an application entry
    and still goes through the same dangling-name check every policy name gets.

    ``readings`` is what the run read from the targets
    (:attr:`~sopuli.constraints.Constraints.bounds`), resolved once for the run
    by :func:`_constraints_for` and passed in rather than read here: they are a
    property of the *targets*, not of the binding, and a function called once per
    account is the wrong place to open a connection.

    **Every target that shares the password is added here**, because each of
    them reads the one value that is staged (:func:`_sharing_targets`). That
    includes a target the selectors left out, so ``estate`` is the config before
    they narrowed it (:func:`_declared_estate`). Nothing logs in to such a
    target: only its product's fixed limit and its product's refused rules are
    used. Each target's product limit is added where ``readings`` has no reading
    for it, so every verb that draws is held to them without passing them.
    ``products`` is those targets' products, unless given, and
    :func:`~sopuli.driver.registry.refused_password_rules` reads it (#1327).
    With no limit at all the policy's declared length governs, which is what
    :func:`sopuli.generate.candidate_for` does with an empty ``readings``.
    """
    chosen, policy, sharing = _draw_inputs(binding, config, estate=estate, name=name)
    if products is None:
        products = frozenset(target.target.type for target in sharing)
    read = {target for target, _ in readings}
    fixed = [pair for pair in _product_limits(sharing) if pair[0] not in read]
    return staging.candidate_for(
        binding,
        policy,
        name=chosen,
        readings=(*readings, *fixed),
        supplied=supplied,
        enforce=enforce,
        products=products,
    )


def _require_drawable(
    binding: Binding, config: Config, *, estate: Config, name: str | None
) -> None:
    """Refuse a policy that no password could be drawn for, under the fixed
    limits of every target in ``estate`` that shares ``binding``'s password,
    and draw nothing.

    The refusal :func:`_candidate` would make for a drawn password with no
    reading, through :func:`sopuli.generate.require_drawable`, so a caller can
    ask before any target login without making a password it throws away. Both
    take their policy and targets from :func:`_draw_inputs`, so they cannot
    disagree about which limits hold.
    """
    _, policy, sharing = _draw_inputs(binding, config, estate=estate, name=name)
    staging.require_drawable(policy, _product_limits(sharing))


def _draw_inputs(
    binding: Binding, config: Config, *, estate: Config, name: str | None
) -> tuple[str, PasswordPolicy, list[ExpandedTarget]]:
    """The policy's name, the policy, and the targets that share the password:
    what :func:`_candidate` and :func:`_require_drawable` both draw from.

    ``name`` is `--policy`, which overrides the binding's own name before the
    file's chain is consulted.
    """
    effective = binding if name is None else replace(binding, policy=name)
    chosen, policy = staging.policy_for(config, effective)
    return chosen, policy, _sharing_targets(estate, binding)


def _sharing_targets(estate: Config, binding: Binding) -> list[ExpandedTarget]:
    """``binding``'s target and every target in ``estate`` whose binding reads
    the same password.

    ``estate`` is the whole config, so a target the selectors left out is here.
    ``binding``'s own target is named directly as well as found by its key. That
    is defensive: a selected binding that reaches a draw has its store, and its
    copy in the estate has the same key.

    **A binding with no store yet counts where its path and place match.** Its
    store would come from a profile or ``SOPULI_VAULT``, so it may be the same
    one. Counting it can only add a limit, which is the safe way to be wrong,
    and it is how :func:`_left_out` treats such a binding.
    """
    key = staging.password_key(binding)
    sharing = [binding]
    if key is not None:
        for one in estate.bindings:
            declared = declared_password_key(one)
            if declared is None:
                continue
            if declared == key or (
                declared.store is None and (declared.path, declared.place) == (key.path, key.place)
            ):
                sharing.append(one)
    return _targets_of(estate, sharing)


def _product_limits(targets: Sequence[ExpandedTarget]) -> list[tuple[str, ByteLimit]]:
    """The fixed limit of each of ``targets`` whose product has one.

    On PostgreSQL, MySQL and MariaDB the limit is a fact about the product, so
    `--offline` or an unreachable target still knows it, and a password over it
    is one every `creds apply` there refuses.
    """
    return [
        (target.name, limit)
        for target in targets
        if (limit := DRIVERS[target.target.type].fixed_limit) is not None
    ]


def _constraints_for(
    bindings: Sequence[Binding],
    run: Invocation,
    config: Config,
    *,
    offline: bool,
    fixed: Sequence[tuple[str, ByteLimit]] = (),
) -> tuple[Constraints, dict[str, Error], dict[tuple[str, str], str]]:
    """What the selected targets say a password may be (UC-1 §4 step 2), why
    each target that did not answer did not, and each ``(target, account)``
    that a guardrail check no flag waives refuses whatever is granted, with the
    reason (:func:`_reserved_on`, #1174). The last is read over the same
    connection, for the reason the limit is.

    **One connection per target, not per account** (§4 step 2). A selection
    routinely puts several accounts on one database, so each distinct target is
    asked once, and the strictest answer governs. Asking per account would
    multiply connections by a factor the config decides.

    **Every failure here is a caveat, not an error.** A target that will not
    answer costs the run nothing but strictness, and §4 says so plainly: fall back
    to the policy's declared limits and say so. That is why this catches broadly
    -- a listener that is down, a credential that is wrong, a driver that is not
    installed and a wallet that cannot be read are all the same thing to a
    command that is not going to write to a database either way. The error is
    kept all the same, and reported beside the fallback: the fallback is the
    run's to take, and the reason is the operator's to fix.

    `--dry-run` still reads. The plan is a claim about what would be staged, and
    a preview that skipped the constraint would be previewing a different draw
    from the one the real run makes.

    ``fixed`` is each target's product limit (:func:`_product_limits`). A
    target that gave no reading keeps it, `--offline` included.
    """
    if offline:
        return (
            Constraints(source=constraint_source.UNREAD, product_limits=tuple(fixed)),
            {},
            {},
        )

    readings: list[tuple[str, ByteLimit]] = []
    accounts: list[tuple[str, AccountConstraints]] = []
    errors: dict[str, Error] = {}
    reserved: dict[tuple[str, str], str] = {}
    for name in dict.fromkeys(binding.target for binding in bindings):
        session = None
        try:
            session = _open_session(_expanded(config, name), run, config)
            readings.append((name, session.byte_limit()))
            accounts.extend(_profile_readings(session, name, bindings))
            reserved.update(_reserved_on(session, name, bindings))
        except Exception as error:  # noqa: BLE001 -- every failure takes the same fallback
            # The fallback is the same for every failure; the reason is kept.
            errors[name] = _finding(error)
        finally:
            if session is not None:
                with suppress(Exception):
                    session.close()
    found = constraint_source.survey(
        readings, unreachable=list(errors), accounts=accounts, product_limits=fixed
    )
    return found, errors, reserved


def _reserved_on(
    session: Any, target: str, bindings: Sequence[Binding]
) -> dict[tuple[str, str], str]:
    """Each account on ``target`` that guardrail check 6, 8 or 9 refuses whatever
    is granted (#1174), or that has SQL Server's ``MUST_CHANGE`` pending, which
    no value can pass (#1594), keyed ``(target, account)``, with the reason.

    `creds generate` skips such an account, so it stages no `pending` that no
    run could apply. **An account whose state cannot be read is not skipped.**
    Nothing was established about it, and `creds apply`'s guardrails still
    refuse it there if they must; skipping on an unread state would turn a
    failed read into a decision.
    """
    found: dict[tuple[str, str], str] = {}
    for account in _declared_on(bindings, target):
        try:
            state = session.describe_user(account)
        except Exception:  # noqa: BLE001 -- unread is not refused; see the docstring
            continue
        refusal = None if state is None else guardrails.server_refusal(state)
        if refusal is not None:
            found[(target, account)] = refusal.reason
        elif state is not None and state.pending_must_change:
            # SQL Server: no value can be set until the owner changes the
            # password, so a `pending` would be applied nowhere (#1594).
            found[(target, account)] = MUST_CHANGE_PENDING
    return found


def _split_reserved(
    candidates: Sequence[Candidate], reserved: Mapping[tuple[str, str], str]
) -> tuple[list[Candidate], list[tuple[Candidate, str]]]:
    """The candidates to stage, and the ones to skip with the reason (#1174).

    **A password refused on one target is staged for none**, as `creds apply`
    changes on no target a credential a guardrail refuses on one (#872). One
    password serves every binding that shares its ref, and a `pending` staged
    for it would be applied nowhere: its own target refuses it, and `apply`
    holds the others back. So every binding of that password is skipped, and
    the detail on a binding whose own target does not refuse it names the one
    that does.
    """
    refusing: dict[object, list[tuple[str, str]]] = {}
    for candidate in candidates:
        binding = candidate.binding
        reason = reserved.get((binding.target, binding.account))
        if reason is not None:
            key = staging.password_key(binding) or id(candidate)
            refusing.setdefault(key, []).append((binding.target, reason))
    kept: list[Candidate] = []
    skipped: list[tuple[Candidate, str]] = []
    for candidate in candidates:
        binding = candidate.binding
        own = reserved.get((binding.target, binding.account))
        where = refusing.get(staging.password_key(binding) or id(candidate))
        if own is not None:
            skipped.append((candidate, own))
        elif where:
            names = ", ".join(target for target, _ in where)
            skipped.append(
                (candidate, f"this credential cannot be applied on {names}, so it was not staged")
            )
        else:
            kept.append(candidate)
    return kept, skipped


def _profile_readings(
    session: Any, target: str, bindings: Sequence[Binding]
) -> list[tuple[str, AccountConstraints]]:
    """The reporting half of §4 step 2, on the connection already open.

    A verify function, the reuse resources and the account's verifiers -- read
    per account because they are properties of an account's *profile*, and read
    over the session the byte limit came from because a second connection to the
    same database to ask a second question would be a connection per account by
    another name.

    **A failure here is silence, not a caveat.** The target answered: it gave the
    limit that governs the draw, and losing that because a profile could not be
    read would turn a report nobody asked for into a downgrade of the one thing
    this command needs. So it is caught per account, and an account that could
    not be read is simply absent from the section -- which is what the section
    means by absent.
    """
    found: list[tuple[str, AccountConstraints]] = []
    for account in _declared_on(bindings, target):
        try:
            one = session.password_constraints(account)
        except Exception:  # noqa: BLE001 -- reporting only; see the docstring
            continue
        if one is not None:
            found.append((target, one))
    return found


def _refuse_terminal_stdin() -> None:
    """Refuse ``--from-stdin`` when stdin is a terminal (#862).

    The flag is for a pipe or a redirect. At a terminal the read would wait for
    end of input, and the password the operator typed would show on the screen,
    in the scrollback and in any recording of the session.

    **What it cannot see.** On Windows, mintty (Git Bash, MSYS2) without
    ``winpty`` gives a program a named pipe for stdin, and a pipe from a person
    typing cannot be told from a pipe from another program. ``isatty`` says no
    there, so the read proceeds. ``winpty`` or Windows Terminal gives the
    console the check needs.
    """
    if is_a_terminal(sys.stdin):
        raise ArgumentError(
            "--from-stdin was given and stdin is a terminal",
            hint=(
                "pipe the password in, or redirect it from a file -- typed at a terminal, "
                "it would show on the screen"
            ),
        )


def _password_from_stdin() -> Secret:
    """Read one password from stdin (invariant 1: never from an option value).

    One trailing newline is stripped and nothing else is --
    :func:`sopuli.material.strip_one_newline`, *called* rather than restated. A
    password may legitimately end in a space, and a pipe appends a newline that
    was never part of it; the shared function also handles ``\r\n``, which a
    local copy of the rule did not, and Windows is precisely where P4 asks for
    identical behaviour.

    A stdin that is a terminal was refused before this, at the start of the
    command (:func:`_refuse_terminal_stdin`).
    """
    try:
        # Bytes, then a strict decode. The text stream decodes with
        # `surrogateescape`, which turns a byte that is not UTF-8 into a
        # surrogate character, and a later encoding error quotes it with its
        # position. Python's decode error names the byte too, so it is not
        # repeated (#785).
        text = strip_one_newline(sys.stdin.buffer.read().decode(ENCODING))
    except UnicodeDecodeError as error:
        raise ArgumentError(
            "--from-stdin was given and stdin is not UTF-8 text",
            hint="pipe the password in as UTF-8 text",
        ) from error
    if not text:
        raise ArgumentError(
            "--from-stdin was given and stdin was empty",
            hint="pipe the password in, and check nothing else has already consumed stdin",
        )
    return Secret(text)


def _with_stages(
    plan: Any,
    keyed: Sequence[tuple[Binding, LockKey]],
    found: Mapping[LockKey, Any],
    *,
    promote: bool,
) -> Any:
    """``plan`` with what the plan-time read found, per unit.

    ``keyed`` is each binding with its document. ``unknown`` where the document
    was not read: :func:`_plan_documents` leaves it out of ``found``, and saying
    ``absent`` would tell a consumer it needs no flag when nobody knows. An empty
    ``found`` is the plan before the read, so every unit is ``unknown``.
    """
    pending: dict[tuple[str, str], str] = {}
    current: dict[tuple[str, str], str] = {}
    for binding, key in keyed:
        unit = (binding.account, binding.target)
        if key not in found:
            pending[unit] = "unknown"
            if promote:
                current[unit] = "unknown"
            continue
        document = found[key]
        pending[unit] = "staged" if _is_staged(document, binding.secret) else "absent"
        if promote:
            current[unit] = _current_state(document, binding.secret)
    return plan_builder.with_stages(plan, pending=pending, current=current)


def _current_state(document: Any, ref: SecretRef | None) -> str:
    """``plan.units[].current`` for one ref: ``seeded``, ``replaced`` or ``unknown``.

    ``unknown`` where the ref does not resolve in the document. The gate does not
    count such a ref as a holder (:func:`_holds_current`), and the write reports
    the configuration problem. ``seeded`` would tell a consumer it needs no flag
    for a run that is about to fail.
    """
    if ref is None:  # pragma: no cover - bindings without a ref have no document
        return "unknown"
    try:
        held = resolve(document.data if document is not None else None, ref)
    except Exception:  # noqa: BLE001 -- see the docstring
        return "unknown"
    return "seeded" if held is None else "replaced"


def _plan_documents(
    keys: Iterable[LockKey], stores: Mapping[str, SecretStore]
) -> tuple[dict[LockKey, Any], dict[LockKey, str]]:
    """Each document as the plan-time read found it (decision #257, #769).

    The input to the plan's two gates: `--promote` over a `current`, and any
    write over a staged `pending`. Each gate also shapes the plan's own output,
    so an operator sees which accounts a flag is about without counting them.

    **Read before the lock, and used for none of the values written.** What
    comes back here classifies accounts and nothing else. The document is read
    again inside the lock, by :func:`_stage` and :func:`_promote_document`,
    because a value read before acquiring is a value another run may have
    replaced in between. Carrying it forward would write a `previous` that never
    was `current`.

    A document that cannot be read is left out of the first mapping rather
    than raising, and the second holds the store's message for it. The write is
    about to fail on the same store and will say so per document; refusing here
    would report a vault outage as a refusal to overwrite, which is a different
    thing to go and fix. The plan prints the message, so a preview does not
    read as a document with nothing in it.
    """
    found: dict[LockKey, Any] = {}
    errors: dict[LockKey, str] = {}
    for key in keys:
        store = stores.get(key.store)
        if store is None:  # pragma: no cover - the stores are opened from these keys
            continue
        try:
            found[key] = store.read(key.path)
        except LayoutChangedError:
            # Not an outage: the plan refuses it, before the lock.
            raise
        except Exception as error:  # noqa: BLE001 -- see the docstring: the write reports it
            errors[key] = _finding(error).message
    return found, errors


def _holders(
    writes: Sequence[DocumentWrite],
    documents: Mapping[LockKey, Any],
    holds: Callable[[Any, Candidate], bool],
) -> dict[LockKey, tuple[str, ...]]:
    """Which selected accounts ``holds`` is true of, per document that was read."""
    found: dict[LockKey, tuple[str, ...]] = {}
    for write in writes:
        if write.key not in documents:
            continue
        holders = tuple(
            candidate.binding.account
            for candidate in write.candidates
            if holds(documents[write.key], candidate)
        )
        if holders:
            found[write.key] = holders
    return found


def _generate_holders(
    writes: Sequence[DocumentWrite],
    documents: Mapping[LockKey, Any],
    *,
    promote: bool,
    discard: bool,
    overwrite: bool,
    run: Invocation,
) -> tuple[dict[LockKey, tuple[str, ...]], dict[LockKey, tuple[str, ...]]]:
    """`creds generate`'s two plan-time gates over what the stores hold.

    Returns the accounts whose `current` the write would replace (only under
    `--promote`) and those whose `pending` it would replace, and refuses where
    the flag that authorises either is missing. Called before the question and
    again after it, over a fresh read (#1261).

    Never refuses under `--dry-run`: a preview is how somebody finds out they
    need a flag, and refusing to show it would leave them guessing which
    accounts it was about.
    """
    held = _holders(writes, documents, _holds_current) if promote else {}
    staged_over = _holders(writes, documents, _holds_pending)
    if staged_over and not discard and not run.dry_run:
        _refuse_discard(staged_over, current={} if overwrite else held)
    if held and not overwrite and not run.dry_run:
        _refuse_overwrite(held)
    return held, staged_over


def _holds_current(document: Any, candidate: Candidate) -> bool:
    """Whether this account's `current` is already there.

    A ref that will not resolve is **not** a holder. `resolve` raises on a
    document of the wrong shape -- a container where a password should be -- and
    that is a configuration problem the write will report; reading it as "there
    is a current here" would turn it into a refusal naming the wrong cause.

    :func:`_current_state` decides it, so the gate and the plan's `current`
    cannot disagree.
    """
    return _current_state(document, candidate.binding.secret) == "replaced"


def _is_staged(document: Any, ref: SecretRef | None) -> bool:
    """Whether ``ref`` has a `pending` in ``document`` (#769).

    The one test for it, used by every gate that refuses over a `pending` and
    by the warning that one was replaced. **Any value counts**, not only text: a
    gate that let a value through because it was the wrong shape would discard
    it, and refusing is the safe way to be wrong.
    """
    if document is None or ref is None:
        return False
    return stage_layout(ref).read(document.data, PENDING) is not None


def _holds_pending(document: Any, candidate: Candidate) -> bool:
    """:func:`_is_staged` for one candidate, in the shape :func:`_holders` takes."""
    return _is_staged(document, candidate.binding.secret)


def _listed(accounts: Iterable[str]) -> list[str]:
    """Each account once, sorted, for a message that names them.

    Once, because one account bound on two targets can share a document, and a
    message naming it twice would count it twice.
    """
    return sorted(set(accounts))


def _named(held: Mapping[LockKey, Sequence[str]]) -> list[str]:
    """:func:`_listed` over every account in ``held``."""
    return _listed(account for accounts in held.values() for account in accounts)


def _unread_note(key: LockKey, error: str | None) -> str:
    """The plan's line for a document the plan-time read could not reach.

    The store's own message goes with it, so a refused token reads as a refused
    token and not as a document that might have nothing in it.
    """
    why = f" ({error})" if error else ""
    return f"could not read {key}{why}, so whether a `pending` is staged there is not known"


def _staged_note(held: Mapping[LockKey, Sequence[str]], *, authorised: bool) -> str:
    """The plan's line for the accounts that already have a `pending`."""
    listed = ", ".join(_named(held))
    if authorised:
        return f"discards the staged `pending` of {listed} (--overwrite-pending)"
    return (
        f"a `pending` is already staged for {listed}; the run refuses without --overwrite-pending"
    )


def _have(named: Sequence[str]) -> str:
    """``has`` or ``have``, to agree with the count of ``named``."""
    return "has" if len(named) == 1 else "have"


def _refuse_discard(
    held: Mapping[LockKey, Sequence[str]], *, current: Mapping[LockKey, Sequence[str]]
) -> None:
    """Stop a write over a staged `pending` that nobody authorised (#769).

    **Exit 8**, as :func:`_refuse_overwrite` is, for its reason: an
    authorisation is missing, and nothing is broken. The usual next step is
    `creds apply`, which applies and promotes what is staged, so the hint names
    it first.

    ``current`` is what `--promote` would also replace without its flag. Both
    are named in one refusal, so an operator does not add one flag only to be
    refused for the other.
    """
    named = _named(held)
    message = (
        f"{len(named)} of the selected accounts already {_have(named)} a `pending` staged "
        f"({', '.join(named)}), and this run would discard it"
    )
    hint = (
        "run `sopuli creds apply` to apply and promote what is staged, or pass "
        "--overwrite-pending to discard it"
    )
    if current:
        replacing = _named(current)
        message += (
            f"; {len(replacing)} already {_have(replacing)} a `current` "
            f"({', '.join(replacing)}), and promoting would replace it"
        )
        hint += ", and --overwrite-current to replace the `current`"
    raise RefusedError(message, hint=hint)


def _refuse_overwrite(held: Mapping[LockKey, Sequence[str]]) -> None:
    """Stop a promote that would replace a `current` nobody authorised (decision #257).

    Invariant 7's exception is `--overwrite-current` and this is where the
    exception is enforced. **Exit 8**, which is "aborted, or confirmation
    declined": a required authorisation nobody gave is that, and the file is not
    wrong and the run is not broken.

    **Named accounts, not a count.** The operator's next move is to decide
    whether those particular passwords may be replaced, and a message saying
    "3 accounts" sends them to `--dry-run` to find out which -- which they can
    still do, and should not have to.
    """
    named = sorted(account for accounts in held.values() for account in accounts)
    listed = ", ".join(named)
    raise RefusedError(
        f"{len(named)} of the selected accounts already have a `current` in the vault "
        f"({listed}), and promoting would replace what applications are reading",
        hint=(
            "pass --overwrite-current to authorise replacing them, --dry-run to see "
            "which would be seeded and which replaced, or drop --promote to stage a "
            "`pending` instead"
        ),
    )


def _promote_document(
    write: DocumentWrite,
    store: SecretStore,
    *,
    authorised: bool,
    discard: bool,
    out: list[dict[str, Any]],
    run: Invocation,
) -> list[tuple[Candidate, str, str]]:
    """Write one document's passwords straight to `current` (UC-1 §4, decision #257).

    The same shape as :func:`_stage` -- one read, one compare-and-set, one
    outcome shared by every account in the document -- and the same reason for
    sharing it: one write either landed or it did not.

    **Both authorisations are checked again here**, against the document this
    run actually holds the lock on. The plan-time refusals read before
    acquiring, so a `current` or a `pending` written in between would otherwise
    be replaced by a run that was told there was none. Where a flag was passed
    there is nothing left to check for it: it applies wherever it is needed.

    **`previous` comes from this read**, not from the plan-time one. It is the
    value `current` held a moment ago under this lock, which is the only reading
    that can be true of the write it accompanies.

    Reuses :func:`sopuli.apply.promotion_patch` rather than spelling a second
    promotion. What that function does beyond `current` and `previous` is
    exactly what is wanted here: it clears `pending` and the `origin` describing
    it, and a staged password left beside a freshly promoted one is a password
    the next `apply` would prefer -- `--source` defaults to `pending` where there
    is one, so leaving it would let a later run undo this one.

    A seeded document therefore acquires an empty ``pending`` and ``origin``,
    which is the clearing meeting a document that had neither. Cosmetic and
    deliberately not special-cased: :meth:`~sopuli.payload.StageLayout.read`
    answers an empty container exactly as it answers an absent one, and one
    definition of what a promotion writes is worth more than a tidier first
    version.
    """
    emitter = run.emitter()
    existing = store.read(write.key.path)
    emitter.event(run.document, "vault.read", data=_vault_event(write.key, existing))
    # Before either refusal below, as `_stage` announces before its write: the
    # passwords were drawn whatever becomes of this document, and the row says what
    # did.
    _announce_draws(write, run, stage=CURRENT)
    cas = 0 if existing is None else existing.version
    data = existing.data if existing is not None else None

    entries: list[apply_states.Promotable] = []
    replaced: list[str] = []
    for candidate in write.candidates:
        ref = candidate.binding.secret
        try:
            held = resolve(data, ref) if ref is not None else None
        except StoreError as error:
            # A document shaped the way this ref does not address -- the config
            # and the vault disagree about where a password lives. Reported per
            # document like a refused write, rather than raised: it is one
            # document's problem, and a run over twenty of them should write the
            # nineteen it can. The plan-time read reached the same document and
            # said nothing for the same reason (`_holds_current`), which is what
            # makes this the place the disagreement is named.
            reported = _finding(error)
            return _reported(
                write, FAILED, reported.message, out=out, stage=CURRENT, error=reported
            )
        if held is not None:
            replaced.append(candidate.binding.account)
        entries.append(
            apply_states.Promotable(
                binding=candidate.binding,
                value=candidate.value,
                replaces=held,
                policy=candidate.policy,
                # Empty, and that is the whole of what `--promote` is: no target
                # confirmed this password, because none was asked. A stamp
                # naming targets would claim a confirmation that never happened.
                targets=(),
            )
        )

    staged = _already_pending(existing, write)
    if staged and not discard:
        return _reported(
            write,
            FAILED,
            _appeared(staged, UNAUTHORISED),
            out=out,
            stage=CURRENT,
        )
    if replaced and not authorised:
        return _reported(
            write,
            FAILED,
            f"a `current` appeared for {', '.join(replaced)} after the plan was made, "
            f"and replacing it was not authorised (--overwrite-current)",
            out=out,
            stage=CURRENT,
        )

    # Invariant 7's one exception, on the stream as what it is: a promotion no
    # database confirmed. `vault.promote` rather than `vault.write`, because what a
    # consumer watches that event for -- `current` changed, applications will now
    # fetch this -- is exactly what happens here. A document refused before the
    # write (above) sends none, as in `apply`.
    patch = apply_states.promotion_patch(entries, at=utc_now(), by=_rotated_by())
    try:
        written = write_credential(store, write.key.path, patch, cas=cas)
    except Exception as error:  # noqa: BLE001 -- a per-document finding
        reported = _finding(error)
        emitter.event(
            run.document,
            "vault.promote",
            data={
                "vault": write.key.store,
                "path": write.key.path,
                "promoted_to": None,
                "error": reported.to_dict(),
            },
        )
        return _reported(write, FAILED, reported.message, out=out, stage=CURRENT, error=reported)
    emitter.event(
        run.document,
        "vault.promote",
        data={"vault": write.key.store, "path": write.key.path, "promoted_to": written.reported},
    )

    return _reported(
        write,
        VAULT_ONLY,
        f"promoted to v{written.reported}",
        out=out,
        stage=CURRENT,
        version=written.reported,
        # The `pending` this promotion cleared, warned about as the staging
        # path warns: anything holding it is now stale.
        replaced=staged,
        overwritten=tuple(replaced),
        mechanism=written.mechanism,
    )


def _announce_draws(write: DocumentWrite, run: Invocation, *, stage: str = PENDING) -> None:
    """One ``password.generated`` per drawn password, ahead of its write.

    A supplied one (``--from-stdin``) was not generated, and saying it was would
    give it the wrong provenance on the one channel that reports provenance as
    it happens -- so it gets no event, and its row says ``supplied``.
    """
    emitter = run.emitter()
    for candidate in staging.one_per_password(write.candidates):
        if not candidate.supplied:
            emitter.event(
                run.document,
                "password.generated",
                account=candidate.binding.account,
                data={"vault": write.key.store, "path": write.key.path, "stage": stage},
            )


#: What `generate` says about a `pending` it found under the lock.
UNAUTHORISED = "and discarding it was not authorised (--overwrite-pending)"
#: What `rotate` says instead. It has no flag to discard one, and the run that
#: staged it holds the lock now.
FOR_APPLY = "so this rotation stops there; `sopuli creds apply` finishes what is staged"


def _appeared(staged: Mapping[str, int], remedy: str) -> str:
    """The finding for a `pending` the plan-time read did not see (#769)."""
    return f"a `pending` appeared for {', '.join(sorted(staged))} after the plan was made, {remedy}"


def _stage(
    write: DocumentWrite,
    store: SecretStore,
    *,
    discard: bool,
    remedy: str = UNAUTHORISED,
    out: list[dict[str, Any]],
    run: Invocation,
) -> list[tuple[Candidate, str, str]]:
    """Perform one document's write, and report it per account.

    Every account in the document shares the outcome, because they share the
    write: one compare-and-set either landed or it did not, and reporting one of
    three as staged when it failed would describe a state that never existed.

    ``cas`` is the version that was there, or ``0`` for a document that does not
    exist yet -- which is not a version but an assertion that there is nothing at
    the path, and the one case a merge patch cannot serve.

    **A `pending` found here is discarded only where ``discard`` says so**
    (#769). The plan-time refusal read before the lock, and this is the read
    under it. `rotate` never discards: its plan refused over any `pending` it
    found, so one found now was written after that.
    """
    emitter = run.emitter()
    existing = store.read(write.key.path)
    emitter.event(run.document, "vault.read", data=_vault_event(write.key, existing))
    cas = 0 if existing is None else existing.version
    replaced = _already_pending(existing, write)

    # Before the refusal, as `_promote_document` announces: the passwords were
    # drawn whatever becomes of this document, and the row says what did.
    _announce_draws(write, run)
    if replaced and not discard:
        return _reported(write, FAILED, _appeared(replaced, remedy), out=out)
    try:
        written = write_credential(store, write.key.path, write.patch(stage=PENDING), cas=cas)
    except Exception as error:  # noqa: BLE001 -- a per-document finding
        reported = _finding(error)
        # A per-document finding rather than the end of the run, so the stream
        # says so here: `version: null` with the error, not a missing event.
        emitter.event(
            run.document,
            "vault.write",
            data={**_vault_event(write.key, None), "stage": PENDING, "error": reported.to_dict()},
        )
        return _reported(write, FAILED, reported.message, out=out, error=reported)
    emitter.event(
        run.document,
        "vault.write",
        data={
            "vault": write.key.store,
            "path": write.key.path,
            "version": written.reported,
            "stage": PENDING,
        },
    )

    return _reported(
        write,
        STAGED,
        f"staged v{written.reported}",
        out=out,
        version=written.reported,
        replaced=replaced,
        mechanism=written.mechanism,
    )


def _reported(
    write: DocumentWrite,
    state: str,
    detail: str,
    *,
    out: list[dict[str, Any]],
    stage: str = PENDING,
    version: int | None = None,
    replaced: Mapping[str, int] | None = None,
    overwritten: Sequence[str] = (),
    mechanism: str | None = None,
    error: Error | None = None,
) -> list[tuple[Candidate, str, str]]:
    """One document's outcome, recorded per account.

    The *write* is shared, so the state and the version are; **what was replaced
    is not**. In a shared document one account can have had a `pending` staged
    while its neighbours did not, and telling the neighbours their password was
    replaced sends somebody looking for a credential that never existed. So the
    warning and the detail suffix are looked up per account.

    ``overwritten`` is the same argument one stage along (decision #257): a
    `--promote` can seed one account and replace another's `current` in the same
    write, and replacing a `current` is the more consequential of the two to report
    to the wrong account.
    """
    replaced = replaced or {}
    rows = []
    for candidate in write.candidates:
        account = candidate.binding.account
        was = replaced.get(account)
        line = detail if was is None else f"{detail}, replaced the pending in v{was}"
        if account in overwritten:
            line = f"{line}, replaced the current"
        out.append(
            build_generate_result(
                candidate,
                state=state,
                stage=stage,
                version=version,
                replaced=was,
                overwritten=account in overwritten,
                mechanism=mechanism,
                changed=state in WRITTEN,
                detail=line,
                error=error,
            )
        )
        rows.append((candidate, state, line))
    return rows


def _already_pending(existing: Any, write: DocumentWrite) -> dict[str, int]:
    """Which accounts had a ``pending`` this write is about to replace.

    Per account rather than per document, which is the distinction that matters
    in a shared layout: "nothing was staged" and "something was staged and is now
    gone" are different things to tell an operator, and only the second means a
    password somebody may be holding has just become worthless. Reporting the
    document's answer for every account in it would attach that warning to
    accounts it was never true of.

    The version is the document's own -- there is one per document, and it is
    what an operator would go and read the old value back from. Under native
    staging the pending is a version of its own, recorded in the attributes, so
    that number is the one to read it back from (#1134).
    """
    return {
        candidate.binding.account: stage_version(existing, PENDING)
        for candidate in write.candidates
        if _is_staged(existing, candidate.binding.secret)
    }


@creds_group.command("apply")
@select_option
@click.option(
    "--source",
    "source_stage",
    type=click.Choice(SOURCES),
    default=None,
    help=(
        "Which vault stage to apply. Default: pending if one is staged, else "
        "current. `previous` is the rollback and needs --confirm."
    ),
)
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Required for --source previous.",
)
@click.option(
    "--strategy",
    type=click.Choice(STRATEGIES),
    default=None,
    help=(
        "Rollover strategy. Default: rollover where the database and the account's "
        "profile allow it, staged otherwise. If an account cannot use the strategy "
        "given, the tool refuses the run before it changes anything."
    ),
)
@click.option(
    "--preflight",
    "preflight_all",
    is_flag=True,
    default=False,
    help=(
        "Check every target before writing anything: that it is reachable, is the "
        "container the config names, is open read-write, has the declared accounts "
        "and the profiles their policies assign, and grants the tool account what "
        "it needs. Refuses the run if a check fails, instead of finding the "
        "problem part way through."
    ),
)
@click.option(
    "--lockout-margin",
    type=click.IntRange(0, 100),
    default=DEFAULT_MARGIN,
    show_default=True,
    help="Refuse to attempt a login within this many tries of the lockout limit.",
)
@click.option(
    "--repair",
    "repair_document",
    metavar="FILE",
    type=click.Path(path_type=Path),
    default=None,
    help=(
        "Act only on what a previous run left unconfirmed. Takes a run document "
        "-- an apply or a rotate that exited 4, or a check that exited 3. Narrows "
        "the run; it cannot extend it."
    ),
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help=GUARDRAIL_WAIVER_HELP,
)
@global_options
def creds_apply(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    source_stage: str | None,
    confirm: bool,
    strategy: str | None,
    preflight_all: bool,
    lockout_margin: int,
    repair_document: Path | None,
    force: bool,
    run: Invocation,
) -> str:
    """Set the vault's password on each database, then promote what was staged.

    Passwords always go from the vault to the database. The command never reads
    a password from a database, and no flag makes it do so.

    The command checks each database before it changes it. It logs in with the
    vault's password, as `creds check` does by default, under the same lockout
    guards, and leaves alone a password that already works. A second run
    therefore reports `changed: false`. It spends at most two logins per
    account on each target per run, and it counts them before it starts. It
    does not compare verifiers instead, because that needs the optional
    `READ ON SYS.USER$` grant, which no account can hold on Autonomous
    Database.

    The command does not change a locked account. The `ALTER USER` would
    succeed, but the login that verifies it could not, and the database would
    then hold a password that is in no vault stage. It does change an account
    whose password has expired, because setting a password clears the expiry.

    The promotion is the commit, and it happens once per secret document. In one
    compare-and-set write, under the lock the run holds, `previous` takes the
    old `current`, `current` takes `pending`, and `pending` is cleared. It
    happens only when every target of every account in that document has
    confirmed the new password. A run that touches two documents can promote one
    and not the other.

    Nothing is promoted until it is confirmed. If some targets confirmed and
    others did not, the targets that changed keep the new password, `pending`
    stays, the run exits 4, and each account involved carries a warning.
    Applications read `current`, so until the promotion they read a password
    that part of the estate no longer has. Running the command again is safe,
    and it is the fix.

    A run that leaves out part of a promotion does not promote. Every target
    the config declares for the credential must confirm in this run, and so
    must every other account in the same document that has a staged password.
    A selector that leaves one of them out still changes the databases it
    selects, which is how to roll a password out in stages. The run then
    leaves `pending` in place, exits 4, and names what it left out. To finish,
    run the command again without the selector.

    `--source previous` is the rollback, for when an application turns out to
    hold the old password and the database has to go back to it. The command
    sets `previous` on every selected target and then swaps the two stages in
    the vault, so `current` holds what the databases now have. Both passwords
    come from the vault, so the vault stays the master record. A rollback goes
    back one password only, because the vault keeps only one `previous`. It
    needs `--confirm`, and the tool refuses it while a password is staged,
    because the next run would apply that `pending` and undo the rollback. A
    profile that limits password reuse usually refuses the old password; the
    output then shows SOPULI-W028, and the way back on that profile is a
    rollover window instead.

    The tool chooses the rollover strategy per account. Where the database
    supports gradual password rollover and the account's profile grants a
    window, `rollover` is the default: both passwords work until the window
    closes, so a partial run causes no outage. `--strategy` names a strategy
    instead. If any account cannot use it, the tool refuses the whole run
    before it changes anything. For example, `--strategy staged` is refused
    for an account whose profile grants a window, because Oracle opens the
    window whatever the run asks for.

    `--preflight` checks every target before anything is written: that it is
    reachable, is the container the config names, is open read-write, has the
    declared accounts and the profiles their policies assign, and grants the
    tool account what it needs. The command
    reports every problem it finds and refuses the run. Without it, the run
    could find on the tenth target a problem that was there from the start,
    after nine databases already hold a password that the vault has not
    promoted. It is off by default, so a repair of one target does not pay
    for a check of the whole estate.

    `--repair FILE` limits a run to what an earlier run left unconfirmed. FILE
    is the run document of an `apply` or `rotate` that exited 4, or of a
    `check` that exited 3. The command acts only on the account and target
    pairs that document reports as not confirmed. A run without `--repair`
    reaches the same result, but spends a login on every account on every
    target. `--repair` can only narrow the run: it drops a pair that the
    config no longer declares, and it combines with the other selectors. The
    tool refuses a document made from a different configuration before it
    connects to any target. It only warns about an old document, because a
    pair that has been repaired since costs one login and reports no change.
    """
    document = run.document
    refuse_if_readonly(run.resolved, action="applying a password")
    # Refused here, before anything is read, where the question could not be
    # answered; it is asked later, after the plan (#863).
    _refuse_unanswerable_rollback(source_stage, confirmed=confirm, previewing=run.dry_run, run=run)

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    # The whole declared estate, kept beside the narrowed one: the promotion gate is
    # asked about pairs this run was told to leave out (decision #406), and the
    # filtered config has forgotten them.
    estate = _declared_estate(run.config)
    config = _narrow(run.config, selection)
    # After the selectors, so the two compose as *and* the way every pair of
    # selectors does, and so `refuse_unknown` still judges names against the
    # unfiltered estate. Before the plan, because `max_targets` and
    # `confirm_environments` must answer about the work this run will actually
    # do -- a blast radius counting the whole estate on a two-pair repair would
    # ask for a confirmation the run does not warrant.
    repair_notes: list[str] = []
    if repair_document is not None:
        repair_set = repair_module.read(repair_document, sources=run.sources)
        config = _narrow_to_pairs(config, repair_set.pairs)
        stale = repair_module.staleness(repair_set)
        if stale is not None:
            document.diagnostics.append(stale)
            # Printed as well as serialised: the emitter writes the document or the
            # text and never both, so a diagnostic alone is invisible to the person
            # who ran this by hand -- and they are exactly who a staleness warning
            # is for. Carried on every return path below, including the two that do
            # nothing: "nothing to apply" from a stale document is the case most
            # worth explaining.
            repair_notes.append(stale.message)
    document.selection = selection.as_json() or None

    config = binding_stores.complete(config, env=os.environ, estate=run.config)
    binding_stores.refuse_unresolved(config, action="applying a password")

    run = _with_estate_safety(run, config)
    refuse_if_readonly(run.resolved, action="applying a password", estate=config)
    plan = plan_builder.build(
        config,
        intent=[*_attribute_intent(config), "verify", "password_set", "vault_promote"],
        refreshes=True,
    )
    refuse_if_over_limit(run.resolved, plan.blast_radius, action="applying a password")
    bindings = [binding for binding in config.bindings if binding.secret is not None]
    # A dry run connects only for the pre-flight, for `require_encryption`'s
    # read (#857), for the attribute capability read (#1072), or for a SQL
    # Server target (#1551); without any of them it reads the vault.
    connects = (
        not run.dry_run
        or strategy is not None
        or preflight_all
        or any(
            encryption_required_at(target, config, run.resolved) is not None
            or target.target.type in VALUE_CHECK_TYPES
            for target in _targets_of(config, bindings)
        )
        or bool(_attribute_needs(config, bindings))
    )
    refuse_if_nobody_to_ask(
        _targets_of(config, bindings) if connects else [], run.prompt, action="applying a password"
    )
    _record_plan(
        plan,
        run,
        noun="apply",
        # Neither question is asked where nothing is bound (#1257).
        confirmation_required=bool(bindings)
        and (source_stage == PREVIOUS or _asks_environments(plan, run)),
    )
    # No-ops outside `--output jsonl`, as in `creds check`: nothing here branches on
    # the mode.
    emitter = run.emitter()
    emitter.event(document, "plan.resolved", data=document.plan)

    # Nothing to apply is not asked about, nor refused for want of somebody to
    # ask (#1257): a yes to a run that does nothing means nothing.
    if not bindings:
        document.finish(ExitCode.SUCCESS, Summary())
        return "\n".join(
            [
                render_plan(plan, noun="apply") + "\n\nnothing to apply",
                *render_notices(repair_notes),
            ]
        )

    # The gates' refusals that need no connection, before anything connects. The
    # questions come after the plan-time checks below (#1257): a yes followed by
    # a refusal means nothing, and teaches people to answer without reading.
    # Where a question will be asked, the plan is printed now, before the logins.
    action = "applying a password"
    _require_kubectl(bindings, run)
    demand = _refuse_unconfirmable(plan, run, action=action, confirmed=confirm, noun="apply")
    rolls_back = _asks_rollback(source_stage, confirmed=confirm, previewing=run.dry_run)
    if rolls_back:
        _show_plan(plan, run, noun="apply")

    keys = _document_keys(bindings)
    stores = _staged_stores(
        _stores_for({key.store for key in keys}, config, run=run),
        run,
    )
    # Read once before a question, so a store that cannot be read refuses before
    # anybody is asked: with token auth, opening a store connects to nothing.
    # The run reads again under the lock, after the answer, and acts on that
    # read; this one serves only the plan below.
    read_first = (
        _read_documents(keys, stores, run=run) if demand is not None or rolls_back else None
    )
    # Only a document with something to promote is written, and a native
    # promotion adds no version, so only payload-field documents are read.
    limited = _limited_documents(
        [key for key in keys if not _is_native(stores, key)], stores, read=read_first
    )
    promoting = {
        _lock_key(binding)
        for binding, source in _sources(bindings, limited, stage=source_stage)
        if source is not None and apply_states.promotes(source.stage)
    }
    _plan_version_limits(
        keys, stores, run, adds=_adding(stores, stage=False, promote=True, writes=promoting)
    )
    # Before the preview and before the lock (#857), so a refusal is the same for
    # both and holds no lock. Every target the plan names: one whose accounts have
    # nothing staged is checked too, which can only refuse more. The checks
    # share one login per target.
    scopes: dict[str, Scope | None] = {}
    _require_encryption(_targets_of(config, bindings), run, config, scopes=scopes)
    _require_attribute_capabilities(bindings, run, config, scopes=scopes)
    _require_password_value(_targets_of(config, bindings), run, config, scopes=scopes)
    _require_connection(_targets_of(config, bindings), run, config, scopes=scopes)

    # `--confirm` already means "proceed without asking" here -- it is what
    # `--source previous` requires -- so the flag answers both gates. Two flags
    # for one word would be the sort of distinction only the implementation cares
    # about. The rollback is asked after the plan, so the operator sees which
    # targets it reaches before answering, and only where there is something to
    # roll back (#863). Both questions come before the lock, so a person reading
    # the plan holds no lock. The `--preflight` survey therefore comes after
    # them: it runs under the lock (#857).
    _confirm_rollback(source_stage, confirmed=confirm, previewing=run.dry_run, run=run, plan=plan)
    _ask_environments(plan, run, demand, action=action, noun="apply")

    if run.dry_run:
        # Invariant 8: print the plan, take no lock, write nothing. The documents
        # are still *read*, because which stage an account would be applied from
        # is the thing worth reviewing and a read needs no lock -- `check` runs
        # its whole survey without one.
        previewed = _read_documents(keys, stores, run=run)
        sources = _sources(bindings, previewed, stage=source_stage)
        # Said in the preview as well as in the run, because "would this promote" is
        # what somebody previewing a narrowed apply is asking (decision #406).
        withheld = _withheld(_left_out(bindings, _owing(sources), previewed, estate))
        document.diagnostics.extend(withheld)
        repair_notes.extend(one.message for one in withheld)
        # The pre-flight runs here too, and it is the combination worth having:
        # `--dry-run --preflight` is "show me the plan, and tell me whether it
        # would work". Skipping it under a dry run would make the flag silently
        # mean nothing on the invocation somebody would reach for first. It
        # writes nothing and needs no lock, which is why it can.
        foreseen: list[tuple[str, UserState]] = []
        read: dict[tuple[str, str], UserState] = {}
        surveyed_scopes: dict[str, Scope] = {}
        ending: set[str] = set()
        findings = _preflight(
            _surveyable(sources),
            run,
            config,
            strategy=strategy,
            full=preflight_all,
            rollbacks=_rolling_back(sources),
            reuse=foreseen,
            states=read,
            scopes=surveyed_scopes,
            ending=ending,
        )
        document.diagnostics.extend(_preflight_diagnostics(findings))
        # The warning the run would raise after the statement, raised before it --
        # which is the whole point of asking under `--preflight`.
        reuse_ahead = rollback_reuse(foreseen)
        document.diagnostics.extend(reuse_ahead)
        repair_notes.extend(one.message for one in reuse_ahead)
        if preflight.refusal(findings) is not None:
            return _refuse_preflight(
                findings, document, header=_header(plan, sources), notes=repair_notes
            )
        # The value each SQL Server target with work would be sent (#1564),
        # after the survey's refusal, as in `rotate`.
        versions = _value_versions(_targets_of(config, _surveyable(sources)), run, config)
        document.diagnostics.extend(versions)
        repair_notes.extend(one.message for one in versions)
        # The guardrail pass's answer, from the accounts the survey read (#988).
        # After the refusal: a run the survey stops never reaches the pass. Under
        # `--force` it is the checks no flag waives (#1111).
        shared = _shared_credentials(sources)
        declared = _declared_accounts(run)
        skipped_ahead, named_shared = _guardrail_pass_ahead(
            shared, read, declared=declared, force=force, selection=selection
        )
        document.diagnostics.extend(skipped_ahead)
        repair_notes.extend(one.message for one in skipped_ahead)
        # And each account's own review, which the run asks before its change
        # (#1116).
        refused_ahead, named = _refused_ahead(
            sources,
            read,
            scopes=surveyed_scopes,
            config=config,
            shared=shared,
            declared=declared,
            force=force,
            selection=selection,
            ending=ending,
        )
        document.diagnostics.extend(refused_ahead)
        repair_notes.extend(one.message for one in refused_ahead)
        # A lockout the change would end (#1551), before it is ended. Not for an
        # account the guardrails would skip, here or by the pass: the run
        # changes neither.
        refused = {(notice.target, notice.account) for notice in refused_ahead}
        held = _refusals(shared, read, declared=declared, force=force)
        lockouts = _lockouts_ahead(
            (
                (binding, _stage_of(source))
                for binding, source in sources
                if (binding.target, binding.account) not in refused
                and _credential(binding) not in held
            ),
            read,
            ending,
        )
        for notice in lockouts:
            document.warn_in_text(notice)
        # A survey that passed with a check missing says so here as well as in
        # `diagnostics[]` (decision #606). A refusal has already printed them in its
        # table.
        repair_notes.extend(caveat_notes(findings))
        # A named account the run would stop on fails the preview, as the run.
        stopped = named + named_shared
        document.finish(
            ExitCode.FAILURE if stopped else ExitCode.SUCCESS,
            Summary(total=len(sources), failed=stopped),
        )
        return "\n".join(
            [
                f"{_header(plan, sources)}\n\nnothing was applied (--dry-run)",
                *render_notices(repair_notes),
            ]
        )

    foreseen = []
    manager = LockManager(
        stores={name: _lockable(name, config, stores) for name in {key.store for key in keys}},
        correlation_id=document.correlation_id,
        command="creds apply",
        selection=describe_selection(selection),
        break_expired=_break_expired(run),
        observer=_lock_events(run),
    )

    try:
        with manager.holding(keys):
            # Read under the lock, not before it. A document read first and locked
            # afterwards is one a concurrent `creds generate` may have staged into
            # in between -- and this run would then apply one password and promote
            # a different one.
            documents = _read_documents(keys, stores, run=run)
            sources = _sources(bindings, documents, stage=source_stage)
            # Decided before the first statement and from the config and the
            # document alone, so the run says what it will not do before it does the
            # rest (decision #406). The databases are still changed: a narrowed
            # apply is how a rollout is staged target by target, and it is the
            # promotion that has to wait for the last of them.
            left_out = _left_out(bindings, _owing(sources), documents, estate)
            withheld = _withheld(left_out)
            document.diagnostics.extend(withheld)
            repair_notes.extend(one.message for one in withheld)
            surveyed: dict[tuple[str, str], UserState] = {}
            findings = _preflight(
                _surveyable(sources),
                run,
                config,
                strategy=strategy,
                full=preflight_all,
                rollbacks=_rolling_back(sources),
                reuse=foreseen,
                states=surveyed,
            )
            document.diagnostics.extend(_preflight_diagnostics(findings))
            reuse_ahead = rollback_reuse(foreseen)
            document.diagnostics.extend(reuse_ahead)
            repair_notes.extend(one.message for one in reuse_ahead)
            if preflight.refusal(findings) is not None:
                # Before the first mutation and inside the lock, so the estate
                # cannot change between the survey and the run it was surveying
                # for. Releasing happens on the way out of `holding`, as it does
                # on every other path.
                return _refuse_preflight(
                    findings, document, header=_header(plan, sources), notes=repair_notes
                )
            repair_notes.extend(caveat_notes(findings))
            applied, stolen = _apply_estate(
                sources,
                run,
                config,
                manager=manager,
                margin=lockout_margin,
                strategy=strategy,
                selection=selection,
                force=force,
                requested=source_stage,
                # Only after a full survey, which read every account the pass
                # asks about. `--strategy` alone reads none.
                surveyed=surveyed if preflight_all else None,
                spend_reach=_vault_marks(documents, stores, manager=manager, run=run),
            )
            if stolen is None:
                # §6.4's redraw, between the estate pass and the promotion. After,
                # because a refusal is only discoverable by issuing the statement;
                # before, because nothing may be promoted until the password every
                # target holds is the one `pending` carries.
                applied, stolen = _redraw_estate(
                    applied,
                    documents,
                    stores,
                    run,
                    config,
                    estate=estate,
                    manager=manager,
                    margin=lockout_margin,
                    strategy=strategy,
                    selection=selection,
                    force=force,
                    requested=source_stage,
                    diagnostics=document.diagnostics,
                )
            promotions: dict[LockKey, _Promotion] = {}
            if stolen is None:
                # Nothing is promoted after a takeover, and not because the write
                # would fail -- the fence would catch it. It is that a promotion
                # asserts every target holds this password, and a run stopped part
                # way through has no standing to assert it.
                promotions, stolen = _promote_documents(
                    applied, documents, stores, manager=manager, run=run, left_out=left_out
                )
            # Under the lock, unlike the refresh. A run that promoted or rolled
            # back in between could leave the key on a password this run still
            # knows, and this run would then write one that is no longer
            # `current` (C19). `resourceVersion` covers a change to the Secret
            # between its read and its write.
            writes: dict[KubernetesSecretRef, SecretWrite] = (
                {}
                if stolen is not None
                else _write_kubernetes_secrets(applied, promotions, documents=documents)
            )
    except LockDeniedError as denied:
        _record_locks(document, manager, denied=denied)
        emitter.event(document, "lock.denied", data=denied_entry(denied))
        raise

    _record_locks(document, manager)
    refreshes = _refresh_external_secrets(applied, promotions)
    document.results = [_applied_json(record, promotions, refreshes, writes) for record in applied]
    _stream_results(run)
    unchecked = _guardrail_caveats(applied)
    document.diagnostics.extend(unchecked)
    _warn_rollover_caveats(applied, document)
    _warn_lockouts_ended(applied, document)
    clear = _encryption_notices(applied)
    document.diagnostics.extend(clear)
    # A (target, profile) the pre-flight already warned about is not warned about
    # again: the same code twice in one document would read as two problems. The
    # run's own reading still covers every pair the pre-flight did not see -- all of
    # them, when `--preflight` was not passed.
    warned = {(target, state.profile) for target, state in foreseen}
    reuse_notices = rollback_reuse(
        [
            (record.binding.target, record.reuse)
            for record in applied
            if record.reuse is not None
            and (record.binding.target, record.reuse.profile) not in warned
        ]
    )
    document.diagnostics.extend(reuse_notices)
    # The invocation that repairs this run, for SOPULI-W033 and the repair line
    # below, so the two name one command.
    #
    # Always narrowed the way this run was, even where a promotion was withheld
    # because the run was too narrow (decision #406). A wider line would also
    # act on documents the operator kept narrow on purpose, such as a staged
    # rollout (#1364). `SOPULI-W027` names the pairs the promotion needs.
    rerun = repair_invocation(
        selection=selection,
        config_paths=[str(path) for path in run.config_paths],
        profile=run.profile,
        source=source_stage,
        strategy=strategy,
        repair_file=None if repair_document is None else str(repair_document),
    )
    failed_promotions = _failed_promotions(
        applied, promotions, rerun=rerun if stolen is None else None
    )
    document.diagnostics.extend(failed_promotions)
    skipped_promotions = _skipped_promotions(promotions)
    document.diagnostics.extend(skipped_promotions)
    unconfirmed_promotions = _unconfirmed_promotions(promotions)
    document.diagnostics.extend(unconfirmed_promotions)
    unrefreshed = _unrefreshed(refreshes)
    document.diagnostics.extend(unrefreshed)
    unwritten = _unwritten(applied, writes)
    document.diagnostics.extend(unwritten)
    states = [record.outcome.state for record in applied]
    # `mutated`, not `changed`: an account this run unlocked and did not need to
    # re-password changed, and a summary counting only the DDL would call a run that
    # touched the estate an unchanged one. A Secret key the run wrote counts too,
    # as its row's `changed` does (C19).
    changed = sum(1 for record in applied if record.mutated or _secret_written(record, writes))
    if stolen is not None:
        # `sopuli.lock.errors` leaves this split to the command, because only the
        # command knows what it had applied: 7 says nothing happened, which is true
        # of a run fenced out before its first change and a lie about one fenced out
        # after its ninth. The diagnostic is what separates this exit 4 from the
        # ordinary one -- that one is repaired by running `apply` again
        # (decision #264), and this one must not be.
        document.diagnostics.append(
            Diagnostic(level="error", message=stolen.message, code=LOCK_LOST)
        )
        code = int(ExitCode.PARTIAL if changed else ExitCode.LOCK_HELD)
    else:
        code = apply_states.exit_code_for(
            states,
            # Both questions are asked of the documents that actually read a
            # `pending`. A repair -- a document whose accounts were applied from
            # `current` -- has nothing to promote, so counting it as unpromoted
            # would make a mixed run look like UC-1 §8 case 7 and exit 4 with
            # everything confirmed and nothing wrong.
            promoted=all(one.version is not None for one in promotions.values() if one.promotable),
            promotable=any(one.promotable for one in promotions.values()),
        )
        code = _exit_after_secret_writes(code, writes)
    document.finish(
        code,
        summarise_apply(states, changed=changed, unpromoted=_unpromoted(applied, promotions)),
    )
    rows = [
        (record.binding, record.outcome, record.mutated or _secret_written(record, writes))
        for record in applied
    ]
    promoted = sum(1 for one in promotions.values() if one.version is not None)
    # Exit 4's whole purpose is to point at a remedy (P5, UC-1 §5), so the run that
    # earns it says what to type -- narrowed the way this run was narrowed, because
    # a repair that walks the whole estate spends every login the partial run
    # already spent. Decided here rather than in the renderer: the exit code has one
    # author, and a table offering a remedy on a run that code called successful
    # would be the two describing one run differently (decision #264).
    #
    # No remedy is offered after a takeover, and the suppression is the point: the
    # remedy line says "run this again", which is the one thing not to do while
    # somebody else holds this estate's lock. `stopped` says what happened instead,
    # and `render_apply` refuses to print both.
    repair = (
        rerun
        if code == ExitCode.PARTIAL
        and stolen is None
        and not _same_run_holds_back_again(states, promotions)
        else None
    )
    table = render_apply(
        rows,
        promoted=promoted,
        source=source_stage,
        repair=repair,
        stopped=None if stolen is None else str(stolen),
        repairing=repair_document is not None,
    )
    # Printed as well as put in `diagnostics[]`, which is `creds generate`'s rule
    # (UC-1 §4): the emitter prints the command's text and not the document, so a
    # run-level warning is invisible to somebody reading a terminal -- and a
    # guardrail that did not run, reported only in JSON, is reported to nobody who
    # ran this by hand.
    notes = render_notices(
        repair_notes
        + [one.message for one in failed_promotions]
        + [one.message for one in skipped_promotions]
        + [one.message for one in unconfirmed_promotions]
        + [one.message for one in unrefreshed]
        + _written_notes(writes)
        + [one.message for one in unwritten]
        + [one.message for one in reuse_notices]
        + [one.message for one in unchecked]
        + [one.message for one in clear]
        + _lock_notices(manager)
    )
    return "\n".join([f"{_header(plan, sources)}\n\n{table}", *notes])


@dataclass(frozen=True)
class _Applied:
    """One (account, target) after `creds apply` has finished with it.

    Held rather than reported immediately because a promotion is decided *after*
    every target has been visited, and its version belongs on the row of every
    account in the document it promoted. Building `results[]` as the run went
    would mean either omitting that version or rewriting entries already emitted.
    """

    binding: Binding
    source: Source | None
    outcome: check_states.Outcome
    #: Whether this run issued the ``ALTER USER … IDENTIFIED BY``. Narrower than
    #: the document's ``results[].changed``, which is any mutation at all -- see
    #: :attr:`mutated`, and :func:`sopuli.output.apply_view.build_result`, which
    #: is where the two are reconciled.
    changed: bool
    verified_before: Any | None = None
    version: int | None = None
    rollover: dict[str, Any] | None = None
    #: UC-1 §5's opt-in attributes, one entry per attribute the policy declared.
    #: Empty on every estate that declares none, which is every estate that has not
    #: opted in.
    attributes: tuple[AttributeChange, ...] = ()
    #: §4 guardrails `--force` waived for this account. Empty on every ordinary run,
    #: which is the point: §4 requires the override to survive the waiving, so the
    #: row carries what was gone past rather than merely that the run was allowed to
    #: proceed.
    overridden: tuple[guardrails.Refusal, ...] = ()
    #: §4 checks that could not be run against this account. Empty where every check
    #: had its input; on Oracle, non-empty for check 3 on any target that has not
    #: taken the optional `V$PWFILE_USERS` grant, which is most of them. Reported as
    #: a run-level warning rather than on the row, because what could not be read is
    #: a grant on the *target* and one entry per account would say the same thing
    #: forty times.
    caveats: tuple[guardrails.Caveat, ...] = ()
    duration_ms: int | None = None
    error: Error | None = None
    #: Whether the server refused the *password itself* -- the vendor-neutral
    #: :attr:`~sopuli.driver.protocol.DriverError.regenerate`. Kept on the record
    #: rather than read back off :attr:`error`, which is the run document's
    #: ``Error`` and carries only what the contract emits: adding a field there to
    #: satisfy an internal question would put a decision this tool makes into a
    #: schema other people parse.
    refused: bool = False
    #: How many *extra* passwords this account was given, over the one the run
    #: arrived with. Zero on every ordinary run.
    redraws: int = 0
    #: The account as read before a **rollback** statement, where its profile
    #: restricts reuse (decision #568); ``None`` on every other row. Carried to the
    #: end of the run rather than reported here, because the warning is grouped per
    #: profile and one account cannot see the others on it.
    reuse: UserState | None = None
    #: What the old password a confirmed change kept will not do, from the
    #: driver (#1271): `SOPULI-W064` at the end of the run.
    rollover_caveat: str | None = None
    #: The status of the lockout this run's change ended, such as
    #: ``LOCKED(TIMED)`` on SQL Server on Windows (#1551): `SOPULI-W077` at
    #: the end of the run. ``None`` on every other row. On a row that is not
    #: :attr:`changed`, the statement failed after it was sent, so it may not
    #: have ended the lockout.
    lockout_ended: str | None = None
    #: The encryption of the connection this account's new password was sent
    #: over; ``None`` where no password was sent. Reported once per target at the
    #: end of the run (SOPULI-W031/W032).
    encryption: Encryption | None = None

    @property
    def mutated(self) -> bool:
        """Whether this run changed anything about this account at all.

        The run-level count's question, and not :attr:`changed`'s: an account
        that was unlocked and whose password was already correct changed, and a
        summary that counted only the DDL would report a run that mutated the
        estate as having done nothing.
        """
        return self.changed or any(change.changed for change in self.attributes)


@dataclass(frozen=True)
class _Promotion:
    """What happened to one document once its targets were all in.

    ``version`` is ``None`` for a document that was not promoted, and ``reason``
    says which of the two cases that is: nothing needed promoting, or something
    did and the estate had not earned it.

    ``promotable`` is what keeps those two apart for the exit code. A document
    whose accounts were applied from `current` is a repair: the vault already
    holds what went on the database, so its ``version: None`` must not read as a
    promotion this run owed and did not make. Only the ones that owed a write are
    asked about -- a ``pending`` promoted forward, or a ``previous`` rolled back
    (`apply.PROMOTES`).

    ``error`` is set where the write was made and failed, and ``conflict`` says
    whether the store refused its compare-and-set (UC-1 §8 row 7).

    ``skipped`` is the (account, target) pairs a guardrail skipped for an account
    this document would have promoted (#852), which ``SOPULI-W050`` names. It is
    set with ``held`` as `SOPULI-W050`'s cause, and also with the narrowed cause
    where the run skipped a pair inside its selection (#1364).

    ``held`` says why a document that owed a promotion was held back without a
    write: the run was narrowed (`SOPULI-W027`), a guardrail skipped a target
    (`SOPULI-W050`), or a target did not confirm. Its confirmed rows then carry
    `SOPULI-W049` (#873), because `current` is stale for them too.
    """

    version: int | None
    reason: str
    promotable: bool = False
    mechanism: str | None = None
    error: Error | None = None
    conflict: bool = False
    skipped: tuple[tuple[str, str], ...] = ()
    held: str | None = None
    #: (account, target, state) for each row of a document held back because it
    #: did not confirm, which ``SOPULI-W066`` names (#1328).
    unconfirmed: tuple[tuple[str, str, str], ...] = ()


def _refuse_unanswerable_rollback(
    stage: str | None, *, confirmed: bool, previewing: bool, run: Invocation
) -> None:
    """Refuse a rollback that needs confirmation nobody can give.

    UC-1 section 8 puts `--confirm` on this operation and only this one, and the
    reason is worth saying: `--source previous` is the one invocation whose
    *success* makes an application's current credential stop working. Every other
    thing `apply` does converges the estate on what the vault already says.

    The shape is `lock break`'s, for its reasons (:func:`_confirm_break`): a
    closed stdin is a refusal rather than a prompt that reads EOF -- exit 8
    naming the flag is more use than click aborting on nobody's behalf.
    **Asked first**, before anything is read, so an unattended rollback is told
    about `--confirm` rather than about whatever else would have stopped it
    later. The question itself is asked after the plan (:func:`_confirm_rollback`).

    `--dry-run` needs no confirmation. Nothing is changed, and a preview an
    operator has to authorise is a preview they will stop taking.
    """
    if not _asks_rollback(stage, confirmed=confirmed, previewing=previewing):
        return
    _refuse_if_profile_unattended(run, action="rolling back")
    if not _can_prompt():
        raise RefusedError(
            "rolling back needs confirmation, and there is nobody here to ask",
            hint=(
                "pass --confirm to answer in advance, or --dry-run to see the plan "
                "without touching anything"
            ),
        )


def _confirm_rollback(
    stage: str | None, *, confirmed: bool, previewing: bool, run: Invocation, plan: Any
) -> None:
    """Ask before a rollback, after the plan has been printed (#863).

    Invariant 8. The question names no targets, so an operator answering it
    without the plan would be agreeing to a blast radius nobody had shown them.
    The prompt goes to **stderr**, so a confirmation cannot be skipped by asking
    for JSON, and `confirmation.required` is sent first, as the other gates send
    it, so a stream consumer can tell a waiting run from a hung one.
    :func:`_refuse_unanswerable_rollback` has already refused where nobody can
    answer.
    """
    if not _asks_rollback(stage, confirmed=confirmed, previewing=previewing):
        return
    question = "put the vault's `previous` password back on every selected target?"
    run.emitter().event(run.document, "confirmation.required", data={"prompt": question})
    _show_plan(plan, run, noun="apply")
    _confirm(question, abort=True, err=True)


def _asks_rollback(stage: str | None, *, confirmed: bool, previewing: bool) -> bool:
    """Whether :func:`_confirm_rollback` asks: a real run from `previous`
    without `--confirm`."""
    return stage == PREVIOUS and not confirmed and not previewing


def _document_keys(bindings: Sequence[Binding]) -> list[LockKey]:
    """Every secret document this run touches, in acquisition order.

    The same key `creds generate` writes under and `lock status` prints, through
    the same normaliser -- so a run that stages and a run that applies contend on
    exactly the paths they share. Sorted by
    :func:`~sopuli.lock.keys.acquisition_order`, where the ordering is a deadlock
    property rather than a presentation one.
    """
    found = {
        LockKey(store=binding.vault, path=normalise_path(binding.secret.path))
        for binding in bindings
        if binding.secret is not None and binding.vault is not None
    }
    return list(acquisition_order(found))


def _record_locks(
    document: RunDocument, manager: LockManager, *, denied: LockDeniedError | None = None
) -> None:
    """The lock section, and what the run should say about how it got its locks.

    Called **after** the lock has been let go, on every path out of
    `manager.holding(...)`, early returns included. `release()` flips
    `HeldLock.released`, so a section built while the run still held its locks would
    report `released: false` for locks it gives back immediately afterwards, and the
    document would disagree with the store record.

    One function because the two halves must not come apart. Without
    `lock_diagnostics` here, a run that took over an expired lock would say so
    nowhere, and neither would a run holding an `advisory-only` lock. Both are
    documented output: `01-configuration.md` §3a says `break_expired` and `sopuli
    lock break` "emit the same warning code, because it is the same event", and
    `03-json-output.md` lists `SOPULI-W001` for the second.

    Reporting is not decoration here: `_taken_over`'s own docstring says the
    evidence is gone from the path the moment the takeover write lands, so if this
    run does not report it, nothing ever does.
    """
    document.lock = build_lock_section(manager, denied=denied)
    document.diagnostics.extend(lock_diagnostics(manager))


def _stream_results(run: Invocation) -> None:
    """One ``target.finished`` per ``results[]`` entry, once the rows are final.

    After the promotion, and not as each target finished -- which is where
    `creds check` sends them. A mutating row is not final until its document's
    promotion is decided: `promoted_to` and the `vault_promote` action are
    written on every account the promotion covered, and a redraw can replace a
    row after its target was left. 03 §5 promises `target.finished` *is* the
    `results[]` entry, so it waits for the entry to exist; the progress in
    between is `password.applied` and `verification.done`.
    """
    emitter = run.emitter()
    for result in run.document.results or []:
        emitter.event(
            run.document,
            "target.finished",
            account=result["account"],
            target=result["target"],
            data=result,
        )


def _lock_events(run: Invocation) -> Callable[[str, HeldLock], None]:
    """What a streamed run says as each lock is taken and let go.

    Handed to the manager rather than called around ``holding()``, because only
    the manager sees a partial acquisition: two locks taken and released before
    the third is denied are in ``lock.held[]`` on exit 7, and a stream that
    reported them only after the fact would put them after the denial that
    caused their release. The payload is the ``held[]`` entry as of that moment
    -- 03 §5's rule that event payloads reuse the run schema's shapes.
    """
    emitter = run.emitter()

    def observe(event: str, held: HeldLock) -> None:
        emitter.event(run.document, event, data=held_entry(held))

    return observe


def _lock_notices(manager: LockManager) -> list[str]:
    """Lock findings a person reading a terminal has to see.

    UC-1 §4's rule that a warning is *surfaced*, applied to the one lock
    diagnostic that asks the reader to go and do something: a warning that cannot be
    seen in the default output is not surfaced, and the emitter prints the command's
    text rather than the document. A path created without `cas_required` is a thing
    to fix in the vault, and a JSON-only report of it reaches nobody who ran this by
    hand.

    **Only that one.** `SOPULI-W001` and `SOPULI-W002` stay in `diagnostics[]`
    alone, which is a gap rather than a decision -- do not read this function's
    narrowness as an argument that they belong in JSON only.
    """
    return [one.message for one in lock_diagnostics(manager) if one.code == LOCK_PATH_UNGUARDED]


def _break_expired(run: Invocation) -> bool:
    """Whether this run may take over a lock whose holder's claim has lapsed.

    `locking.break_expired` is resolved, ratcheted, cross-checked against `locking:
    advisory-only` at load *and* in `LockManager.__post_init__`, and implemented in
    `decide()`. This is what passes it to every `LockManager` (decision #348).
    Without it the key would always be `False`: an operator who set it would get
    exit 7 on an expired lock, be told by `_hint_for` to set the key they had
    already set, and have no way to see that it was not consulted.

    Absent is not `false`: the setting has no built-in, because nobody having
    asked is a different statement from somebody having written `false`, and
    only the second appears in `invocation.options`. Both mean the same thing
    here, which is why this reads as a plain truth test.

    Nothing checks `advisory-only` at this point on purpose. `references.py`'s
    `_check_breaking_locks_without_a_fence` already refuses the combination for
    the whole file -- any vault, not only the ones a run selects -- and the two
    layers this setting may come from are both blocks in that file. A third
    check here would be a fourth place to disagree about one rule.
    """
    answer = run.resolved.get("locking.break_expired")
    return bool(answer is not None and answer.value)


def _lock_key(binding: Binding) -> LockKey:
    """The lock guarding the document this account's credential lives in.

    One spelling, used by everything that has to name a document: the keys a run
    acquires, the fence check before an `ALTER USER`, the grouping the promotion
    commits by. Three copies of the same two-line expression is three chances for
    one of them to address a different document from the lock being held over it.

    Raises on a binding with no ref rather than returning ``None`` for the caller
    to skip on. Every caller is about to mutate, and "there was no lock to check,
    so none was checked" is the failure the fence exists to prevent, reached
    politely.
    """
    if binding.secret is None or binding.vault is None:
        raise ValueError(f"{binding.account!r} names no secret ref, so it has no lock")
    return LockKey(store=binding.vault, path=normalise_path(binding.secret.path))


def _read_documents(
    keys: Sequence[LockKey], stores: Mapping[str, SecretStore], *, run: Invocation
) -> dict[LockKey, Any]:
    """Each document once, whole.

    Whole rather than per ref, and once rather than per account, for two reasons
    that both matter. A promotion needs what ``current`` held in order to write
    it into ``previous``, so the read has to see more than the value being
    applied; and a document shared by six accounts read six times could return
    six different versions, which is a compare-and-set nobody could reason about.

    **The tool's one spinner lives here**, and it is here rather than at
    `_stores_for` because that is what measuring said. `_stores_for` looked like the
    slow step and is not: with `auth: { method: token }` nothing on that path opens
    a socket at all -- `connect` reads the token and constructs an `httpx.Client`,
    which is local work. Against a vault at an unroutable address with `timeout_s:
    8`, opening the store took 0.7s and *this* function took the remaining eight.
    The round trip is here, on every auth method rather than on some of them, which
    is also why one spinner here covers what two would have.

    One per document rather than one for the loop: they are sequential, and
    naming the path is the difference between "something is happening" and
    "*this* is what is not answering".

    Nothing on this path prompts or prints -- the store layer writes to no
    stream -- which is what keeps the spinner clear of `sopuli.output.spinner`'s
    rule about never being live across a prompt. A verb that reads before its
    question (#1257) has finished the read, and stopped the spinner, before it
    asks.
    """
    emitter = run.emitter()
    documents: dict[LockKey, Any] = {}
    for key in keys:
        with emitter.spinner(f"Reading `{key.store}:{key.path}`"):
            documents[key] = stores[key.store].read(key.path)
        # Where the document was and which version was read -- never what it holds.
        # `version: null` is a path with nothing at it.
        emitter.event(run.document, "vault.read", data=_vault_event(key, documents[key]))
    return documents


def _vault_event(key: LockKey, stored: Any) -> dict[str, Any]:
    """``vault.read``/``vault.write`` payload: the path and a version, no content.

    The same ``vault`` and ``path`` spelling the run document's ``lock.held[]``
    uses for the same document, so a consumer can join the two on it.
    """
    return {
        "vault": key.store,
        "path": key.path,
        "version": None if stored is None else shown_version(stored),
    }


def _sources(
    bindings: Sequence[Binding], documents: Mapping[LockKey, Any], *, stage: str | None = None
) -> list[tuple[Binding, Source | None]]:
    """What each account would be applied from, in binding order.

    ``None`` where the vault holds neither stage. Kept in the list rather than
    filtered out, because an account the config declares and the vault has
    nothing for is a finding this command must report -- dropping it here would
    make it disappear from a run that was explicitly asked about it.
    """
    found = []
    for binding in bindings:
        stored = _stored_document(binding, documents)
        source = (
            None
            if binding.secret is None or stored is None
            else apply_states.source_for(stored.data, binding.secret, stage=stage)
        )
        if source is not None:
            source = replace(source, version=stage_version(stored, source.stage))
        found.append((binding, source))
    return found


def _stored_document(binding: Binding, documents: Mapping[LockKey, Any]) -> Any:
    if binding.secret is None or binding.vault is None:
        return None
    return documents.get(_lock_key(binding))


@dataclass(frozen=True)
class _VaultMarks:
    """The writes a run makes to a credential's document between reading it
    and promoting it, behind the fence. Each returns ``None``, or why it could
    not write. A merge patch names only the binding's target, so the other
    targets' entries stay. The run's copy of the document moves to the version
    the write left, so the promotion compare-and-sets against it.

    Called with a result, it records a staged ``pending``'s reaching login on
    one target (#1316) in :data:`~sopuli.payload.REACHED`.
    :data:`~sopuli.payload.REACH_SPENT` goes in before the login. Where that
    fails, the caller makes no reaching login: a lost mark must never let a
    scheduled `apply` repeat one. :data:`~sopuli.payload.REACH_PASSED` goes in
    after a login that passed, so a later run of this ``pending`` counts the
    target as confirmed. A run that ends between the two has spent the reach
    with nothing to show, and the next ``pending`` brings a new one.

    :meth:`flags_recorded`, :meth:`record_flags` and :meth:`remove_flags` keep
    a SQL Server login's policy flags while its policy is off (#1551,
    :mod:`sopuli.policy_flags`).
    """

    documents: dict[LockKey, Any]
    stores: Mapping[str, SecretStore]
    manager: LockManager
    run: Invocation

    def __call__(self, binding: Binding, result: str) -> str | None:
        assert binding.secret is not None
        return self._write(
            binding, stage_layout(binding.secret).patch(REACHED, {binding.target: result})
        )

    def flags_recorded(self, binding: Binding) -> PolicyFlags | None:
        """The flags the run's copy of the document records for the binding's
        target. Raises
        :class:`~sopuli.policy_flags.PolicyFlagsUnreadableError` for a record
        of the wrong shape, which is never written over."""
        assert binding.secret is not None
        stored = _stored_document(binding, self.documents)
        data = stored.data if stored is not None else None
        return policy_flags.recorded(data, stage_layout(binding.secret), binding.target)

    def record_flags(self, binding: Binding, flags: PolicyFlags) -> str | None:
        assert binding.secret is not None
        layout = stage_layout(binding.secret)
        return self._write(binding, policy_flags.record_patch(layout, binding.target, flags))

    def remove_flags(self, binding: Binding) -> str | None:
        assert binding.secret is not None
        stored = _stored_document(binding, self.documents)
        data = stored.data if stored is not None else None
        layout = stage_layout(binding.secret)
        return self._write(binding, policy_flags.remove_patch(data, layout, binding.target))

    def _write(self, binding: Binding, patch: Mapping[str, Any]) -> str | None:
        key = _lock_key(binding)
        stored = self.documents.get(key)
        assert stored is not None, "the run read this document"
        store = self.stores[key.store]
        self.manager.check(key)
        try:
            written = write_credential(store, key.path, patch, cas=stored.version)
        except Exception as error:  # noqa: BLE001 -- the caller says why in the row
            reported = _finding(error)
            self.run.emitter().event(
                self.run.document,
                "vault.write",
                data={**_vault_event(key, None), "error": reported.to_dict()},
            )
            return reported.message
        try:
            self.documents[key] = store.read(key.path)
        except Exception:  # noqa: BLE001 -- the write landed, and its version is known
            self.documents[key] = replace(
                stored, version=written.version, data=merge(stored.data, patch)
            )
        self.run.emitter().event(
            self.run.document,
            "vault.write",
            data={"vault": key.store, "path": key.path, "version": written.reported},
        )
        return None


def _vault_marks(
    documents: dict[LockKey, Any],
    stores: Mapping[str, SecretStore],
    *,
    manager: LockManager,
    run: Invocation,
) -> _VaultMarks:
    """The run's :class:`_VaultMarks`."""
    return _VaultMarks(documents=documents, stores=stores, manager=manager, run=run)


def _header(plan: Any, sources: Sequence[tuple[Binding, Source | None]]) -> str:
    """The plan, and what would be applied from where."""
    rows = [(binding, source) for binding, source in sources if source is not None]
    if not rows:
        return render_plan(plan, noun="apply")
    return "\n".join([render_plan(plan, noun="apply"), "", *render_source_table(rows)])


def _apply_estate(
    sources: Sequence[tuple[Binding, Source | None]],
    run: Invocation,
    config: Config,
    *,
    manager: LockManager,
    margin: int,
    strategy: str | None,
    selection: Selection,
    force: bool = False,
    requested: str | None = None,
    ask_first: bool = True,
    surveyed: Mapping[tuple[str, str], UserState] | None = None,
    decided: Mapping[Credential, Mapping[str, guardrails.Review]] | None = None,
    rotating: bool = False,
    spend_reach: _VaultMarks | None = None,
) -> tuple[list[_Applied], LockStolenError | None]:
    """Every account, target by target, one connection each.

    ``rotating`` is set by `creds rotate` for the round that sets the
    ``pending`` it staged (:func:`_apply_one`). `creds apply` leaves it unset,
    its redraw rounds included. ``spend_reach`` is :func:`_vault_marks`'s,
    over the documents this run read.

    ``decided`` is a guardrail decision the caller already made from the
    survey, over every credential and not only the shared ones. `creds rotate`
    makes it before staging, so that it stages nothing the guardrails would skip
    (#1009). It is added to the pass's answer, and its credentials are turned
    away on every target. The pass still runs, so a shared account the survey
    did not read is still read for itself.

    ``ask_first`` runs :func:`_refused_somewhere`'s guardrail pass before the
    first change (#872). The redraw's re-apply passes ``False``: its first round
    has already changed some targets, and the restage has written the new
    password over the one they hold, so skipping them now would leave them with
    a password the vault no longer stores anywhere.

    ``surveyed`` is what a full pre-flight read under this run's lock, by
    (target, account). Given it, the pass decides from those reads and opens no
    session of its own (#998). A survey that let the run through has read every
    account the pass asks about: under `--preflight`, a target it could not
    reach, an account it could not read and an account that is not there each
    refuse the run. Should an account the pass asks about still be missing from
    ``surveyed``, the pass reads for itself. The check at the point of change
    still runs, and `SOPULI-W050` still covers a refusal that appears after the
    survey.

    Grouped the way `check` groups and for the same reason: a target with six
    accounts in it is one login for this tool rather than six, and six would be
    six entries in that database's audit trail for one rotation.

    **The lease is renewed at each target boundary** (UC-1 §8 step 5), which is
    where the default 15-minute TTL would otherwise run out on an estate large
    enough to need it. A renewal is a write and goes behind the fence like every
    other, so the boundary is also the check that catches a takeover between one
    target and the next -- before the next target's first `ALTER USER` rather
    than after it. Inside a target, the fence check before each statement renews
    once half the TTL has gone (`LockManager.check`, #864).

    **A stolen lock ends the run and is returned, not raised.** §8 is explicit
    that the run aborts and mutates nothing further, and what it had already
    applied *stands* -- so the results collected so far are the run's document
    and must not be lost with the exception. That is why ``out`` is an
    accumulator: a takeover found before the third account of a target leaves the
    first two in it. The caller decides the exit code, which is the split
    `sopuli.lock.errors` describes -- 7 when nothing had been applied, 4 when
    something had, and only a command that knows what it applied can say.
    """
    by_target = {expanded.name: expanded for expanded in config.expanded_targets}
    grouped: dict[str, list[tuple[Binding, Source | None]]] = {}
    for binding, source in sources:
        grouped.setdefault(binding.target, []).append((binding, source))

    declared = _declared_accounts(run)
    refused: dict[Credential, dict[str, guardrails.Review]] = {}
    unreachable: dict[str, BaseException] = {}
    if ask_first:
        # Under `--force` too: it does not waive a superuser, a reserved role or
        # a global privilege (#1111, #1222), and any of them can refuse a shared
        # credential on one target.
        shared = _shared_credentials(sources)
        try:
            if surveyed is not None and all(
                (binding.target, binding.account) in surveyed
                for bindings in shared.values()
                for binding in bindings
            ):
                # Every account the pass asks about, read by the survey (#998).
                # One it did not read sends the pass to read for itself rather
                # than refuse nothing on it.
                refused = _refusals(shared, surveyed, declared=declared, force=force)
                connected = bool(shared)
            else:
                refused, unreachable, connected = _refused_somewhere(
                    sources,
                    by_target,
                    run,
                    config,
                    declared=declared,
                    force=force,
                    renew=manager.renew,
                )
            if connected:
                # Between taking the lock and the first change sits the survey or
                # the pass, and an estate of slow targets could spend the lease on
                # either. The first target's boundary does not renew.
                manager.renew()
        except LockStolenError as stolen:
            return [], stolen
    for credential, reviews in (decided or {}).items():
        refused.setdefault(credential, {}).update(reviews)
    applied: list[_Applied] = []
    for position, (name, work) in enumerate(grouped.items()):
        try:
            if position:
                manager.renew()
            _apply_target(
                by_target[name],
                work,
                run,
                config,
                manager=manager,
                margin=margin,
                strategy=strategy,
                declared=declared,
                selection=selection,
                force=force,
                requested=requested,
                refused=refused,
                everywhere=set(decided or ()),
                unreachable=unreachable.get(name),
                out=applied,
                rotating=rotating,
                spend_reach=spend_reach,
            )
        except LockStolenError as stolen:
            return applied, stolen
    return applied, None


#: One credential: its document's lock key and its place in the document. Two
#: bindings with the same one share a password (:func:`_by_document`).
Credential = tuple[LockKey, tuple[str, ...]]


def _credential(binding: Binding) -> Credential | None:
    """The credential ``binding`` is for, or ``None`` where it names no ref. The
    one spelling of the key, which :func:`_by_document`'s gate uses too."""
    if binding.secret is None or binding.vault is None:
        return None
    return (_lock_key(binding), place_of(binding.secret))


def _shared_credentials(
    sources: Sequence[tuple[Binding, Source | None]],
) -> dict[Credential, list[Binding]]:
    """The credentials the guardrail pass asks about, with their bindings.

    :func:`_refused_somewhere`'s rule, here so that `--dry-run --preflight`
    forecasts the same set (#988): bound to more than one target, and followed
    by a promotion, or with no password in the vault at all. The second is a
    credential `creds generate` skipped because one target refuses it
    (#1174): its other targets learn the refusal here, rather than reporting
    "run generate first" for a `generate` that would skip it again (#1180).
    """
    return _shared_among(
        binding
        for binding, source in sources
        if source is None or apply_states.promotes(source.stage)
    )


def _shared_among(promoted: Iterable[Binding]) -> dict[Credential, list[Binding]]:
    """Of bindings a promotion follows, the credentials bound to more than one target.

    :func:`_shared_credentials` reads which bindings those are from the staged
    sources. A rotation preview has staged nothing, so it passes every binding
    due (#997). The pass asks the same reads the run's staging decision asks
    (#1009), so a credential it would skip is skipped in both.
    """
    return {
        credential: shared
        for credential, shared in _by_credential(promoted).items()
        if len({binding.target for binding in shared}) > 1
    }


def _by_credential(bindings: Iterable[Binding]) -> dict[Credential, list[Binding]]:
    """Bindings grouped by :func:`_credential`, leaving out those with no ref."""
    grouped: dict[Credential, list[Binding]] = {}
    for binding in bindings:
        credential = _credential(binding)
        if credential is not None:
            grouped.setdefault(credential, []).append(binding)
    return grouped


def _guardrail_pass_ahead(
    shared: Mapping[Credential, Sequence[Binding]],
    states: Mapping[tuple[str, str], UserState],
    *,
    declared: frozenset[str],
    force: bool,
    selection: Selection,
) -> tuple[list[Diagnostic], int]:
    """What the real run's guardrail pass would skip, as `SOPULI-W055` (#988),
    and how many accounts it would stop on.

    ``shared`` is the credentials the pass would ask about, from
    :func:`_shared_credentials` for `apply` and :func:`_shared_among` for a
    rotation preview (#997). ``states`` is what the pre-flight read with
    `describe_user`, by (target, account), so this costs no connection of its
    own. The answer is :func:`_refused_somewhere`'s: the same
    :func:`guardrails.review`. An account the survey could not read is left out,
    as the pass leaves it to the run.

    The count is of accounts `--account` named on a target that refuses them:
    the run's row for one is `REFUSED` (:func:`_refused_row`), and the dry run
    exits 1 for it, as the run does (#1116).
    """
    notices: list[Diagnostic] = []
    named = 0
    for credential, refusing in _refusals(shared, states, declared=declared, force=force).items():
        bound = {binding.target: binding.account for binding in shared[credential]}
        named += sum(
            1
            for binding in shared[credential]
            if binding.target in refusing and selection.names(binding.account)
        )
        notices.append(
            guardrail_pass_ahead(
                str(credential[0]),
                [
                    (target, bound[target], guardrails_reason(review))
                    for target, review in refusing.items()
                ],
                list(bound),
            )
        )
    return notices, named


def _refused_ahead(
    sources: Iterable[tuple[Binding, Source | None]],
    states: Mapping[tuple[str, str], UserState],
    *,
    scopes: Mapping[str, Scope],
    config: Config,
    shared: Collection[Credential],
    declared: frozenset[str],
    force: bool,
    selection: Selection,
    ending: Collection[str] = (),
) -> tuple[list[Diagnostic], int]:
    """What `creds apply`'s guardrails would refuse on an account's own target,
    as `SOPULI-W060` (#1116), and how many of those accounts were named.

    ``ending`` names the targets where a change ends a lockout (#1551). The
    run lets such a login past :func:`apply_states.settled_before_acting`, so
    this does too.

    :func:`_apply_one` reviews each account before it changes it, and skips one
    a guardrail refuses, or stops on it where `--account` named it. This is that
    review, on the accounts the survey read, so it costs no connection. A
    credential in ``shared`` is left out: the guardrail pass decides it for every
    target, and :func:`_guardrail_pass_ahead` forecasts that as `SOPULI-W055`.

    **Only where the review is the run's answer.** The run first asks
    :func:`apply_states.settled_before_acting`, which settles an account with no
    password, a locked one its policy does not unlock, an expired one where the
    target's `expire_password` would not clear it, and a rollback with a
    rotation in flight. This asks the same function with the same inputs: the
    policy's `unlock`, and the capability from the scope the survey read
    (``scopes``). An account with no password that the server reserves is the
    exception, as in the run, because the guardrails answer for it (#1174). A
    target whose scope the survey did not read is not forecast.
    """
    notices: list[Diagnostic] = []
    named = 0
    for binding, source in sources:
        if _credential(binding) in shared:
            continue
        state = states.get((binding.target, binding.account))
        scope = scopes.get(binding.target)
        if state is None or scope is None:
            continue
        reserved = source is None and guardrails.server_reserved(state)
        lockout = _ends_lockout(binding.target in ending, state, _stage_of(source))
        settled = apply_states.settled_before_acting(
            state,
            source,
            unlock=apply_states.attributes_for(config, binding).unlock or lockout is not None,
            expiry_cleared=scope.supports(EXPIRE_PASSWORD),
        )
        if settled is not None and not reserved:
            continue
        review = guardrails.review(state, declared=declared, force=force)
        if not review.permitted:
            stops = selection.names(binding.account)
            named += stops
            notices.append(_refused_ahead_notice(binding, review, named=stops))
    return notices, named


def _rotation_refused_ahead(
    rotating: Iterable[Binding],
    skipped: Mapping[Credential, Mapping[str, guardrails.Review]],
    *,
    shared: Collection[Credential],
    selection: Selection,
) -> tuple[list[Diagnostic], int]:
    """What a rotation would skip on one target, as `SOPULI-W060` (#1116), and
    how many accounts it would stop on.

    ``skipped`` is :func:`_to_stage`'s answer: a credential a guardrail refuses
    is not staged, and the run gives each of its bindings
    :func:`_refused_row`'s row, before anything else is asked of the account.
    So every binding of such a credential is forecast, with its target's
    reason, whatever else the run would have asked of the account. A credential
    in ``shared`` is `SOPULI-W055`'s.
    """
    notices: list[Diagnostic] = []
    named = 0
    for binding in rotating:
        credential = _credential(binding)
        if credential is None or credential in shared or credential not in skipped:
            continue
        review = skipped[credential].get(binding.target)
        if review is None:
            continue
        stops = selection.names(binding.account)
        named += stops
        notices.append(_refused_ahead_notice(binding, review, named=stops))
    return notices, named


def _refused_ahead_notice(
    binding: Binding, review: guardrails.Review, *, named: bool
) -> Diagnostic:
    """One `SOPULI-W060`, worded as the run's own row for the account."""
    return guardrail_refuses_ahead(
        binding.account,
        binding.target,
        guardrails_reason(review, named=named),
        named=named,
    )


def _refusals(
    shared: Mapping[Credential, Sequence[Binding]],
    states: Mapping[tuple[str, str], UserState],
    *,
    declared: frozenset[str],
    force: bool,
) -> dict[Credential, dict[str, guardrails.Review]]:
    """The guardrail pass's decision, on accounts already read (#872).

    Each credential in ``shared`` that a guardrail refuses on some target, mapped
    to each refusing target's review, in binding order. An account missing from
    ``states`` was not read, or does not exist, and refuses nothing here: the
    run's own row reports it. The one rule :func:`_refused_somewhere` and the
    dry run's forecast both apply, so the two cannot come to differ.

    ``force`` is the run's: under `--force` only a check no flag waives refuses,
    a superuser or a reserved role (#1111), as at the point of change.
    """
    refused: dict[Credential, dict[str, guardrails.Review]] = {}
    for credential, bindings in shared.items():
        for binding in bindings:
            state = states.get((binding.target, binding.account))
            if state is None:
                continue
            review = guardrails.review(state, declared=declared, force=force)
            if not review.permitted:
                refused.setdefault(credential, {})[binding.target] = review
    return refused


def _skipped_ahead(
    rotating: Iterable[Binding],
    states: Mapping[tuple[str, str], UserState],
    *,
    declared: frozenset[str],
    force: bool,
) -> dict[Credential, dict[str, guardrails.Review]]:
    """Every credential a rotation's guardrails would skip, before it stages (#1009).

    :func:`_refusals` over every credential, not only the shared ones the pass
    asks about: an account bound to one target is skipped by the check at the
    point of change, and staging it would leave a `pending` nothing applies.
    """
    return _refusals(_by_credential(rotating), states, declared=declared, force=force)


def _to_stage(
    rotating: Sequence[Binding],
    documents: Mapping[LockKey, Any],
    states: Mapping[tuple[str, str], UserState],
    *,
    run: Invocation,
    force: bool,
) -> tuple[list[Binding], dict[Credential, dict[str, guardrails.Review]]]:
    """What a rotation stages, and what it skips, from step 3's reads (#1009).

    One function for the run and its preview, so the preview decides as the run
    does. Refuses over a `pending` among what it stages (#769). Under `--force`
    only a check no flag waives skips a credential.
    """
    skipped = _skipped_ahead(rotating, states, declared=_declared_accounts(run), force=force)
    drawn = [binding for binding in rotating if _credential(binding) not in skipped]
    _refuse_staged_rotation(drawn, documents)
    return drawn, skipped


def _refused_somewhere(
    sources: Sequence[tuple[Binding, Source | None]],
    by_target: Mapping[str, ExpandedTarget],
    run: Invocation,
    config: Config,
    *,
    declared: frozenset[str],
    force: bool,
    renew: Callable[[], None],
) -> tuple[dict[Credential, dict[str, guardrails.Review]], dict[str, BaseException], bool]:
    """The credentials a guardrail refuses on some target, before any is changed;
    the targets the pass could not connect to, with the error; and whether the
    pass tried any.

    Each refused credential maps every target that refuses it to that target's
    review. The estate pass then changes the credential on no target (#872): a
    refusing target's row is the pass's answer, and every other target is read
    and asked by login but not changed (see ``held`` in :func:`_apply_one`).
    A target the pass could not connect to is not tried again: the estate pass
    reports the same error on its rows. ``renew`` is called between targets, so
    the pass cannot spend the lease. Without this pass the run changes
    the credential on the targets it reaches first and learns of the refusal
    later, so those databases hold a password that `current` does not, and the
    promotion is held back with `SOPULI-W050`. With it, no database moves ahead of
    `current`, and :func:`_by_document`'s rule for a credential skipped everywhere
    lets its neighbours promote.

    **Only a credential bound to more than one target is asked about**, and only
    one a promotion follows or one with no password in the vault
    (:func:`_shared_credentials`). With one target the estate pass's own check
    comes before the change anyway, and an apply from `current` promotes
    nothing, so there is no gap to close, and no extra connection.

    **The checks are the estate pass's**: :func:`guardrails.review` on the
    account's `describe_user`. The answer decides every target of a refused
    credential, the refusing ones too, so a refusal that clears between the pass
    and the change cannot let one target move alone. For a credential this pass
    found nothing against, the estate pass still asks at the point of change,
    and W050 covers a refusal found only there. An account the pass cannot read
    is left to the estate pass, which reports it on that row; `--debug` says
    which.
    """
    shared = _shared_credentials(sources)
    asked: dict[str, list[Binding]] = {}
    for bindings in shared.values():
        for binding in bindings:
            asked.setdefault(binding.target, []).append(binding)

    states: dict[tuple[str, str], UserState] = {}
    unreachable: dict[str, BaseException] = {}
    for position, (name, work) in enumerate(asked.items()):
        if position:
            renew()
        try:
            session = _open_session(by_target[name], run, config)
        except Exception as error:  # noqa: BLE001 -- the estate pass reports it per account
            PLANNING.debug("guardrail pass: %s unreachable: %s", name, _finding(error).message)
            unreachable[name] = error
            continue
        try:
            for binding in work:
                try:
                    user = session.describe_user(binding.account)
                except Exception as error:  # noqa: BLE001 -- likewise, on the account's row
                    PLANNING.debug(
                        "guardrail pass: %s on %s left to the run: %s",
                        binding.account,
                        name,
                        _finding(error).message,
                    )
                    continue
                if user is not None:
                    states[(name, binding.account)] = user
        finally:
            with suppress(Exception):
                session.close()
    return _refusals(shared, states, declared=declared, force=force), unreachable, bool(asked)


def _apply_target(
    target: ExpandedTarget,
    work: Sequence[tuple[Binding, Source | None]],
    run: Invocation,
    config: Config,
    *,
    manager: LockManager,
    margin: int,
    strategy: str | None,
    declared: frozenset[str],
    selection: Selection,
    force: bool = False,
    requested: str | None = None,
    refused: Mapping[Credential, Mapping[str, guardrails.Review]] | None = None,
    everywhere: Collection[Credential] = (),
    unreachable: BaseException | None = None,
    out: list[_Applied],
    rotating: bool = False,
    spend_reach: _VaultMarks | None = None,
) -> None:
    """One target's worth of accounts, over one connection.

    A target that cannot be reached is a finding rather than a crash, which is
    `check`'s rule and `doctor`'s -- but it means something stronger here: the
    accounts bound to it are `ERROR`, so the documents they belong to are not
    promoted, so a database that could not be reached cannot cause a password it
    does not have to be advertised to applications.

    ``refused`` is :func:`_refused_somewhere`'s answer. A credential in it is
    changed on no target: see :func:`_refused_row` and ``held`` in
    :func:`_apply_one`. A credential in ``everywhere`` is turned away on every
    target without asking the database: `creds rotate` staged nothing for it
    (#1009), so on a target that does not refuse it there is nothing to apply
    but `current`, and a rotation is not a repair. ``unreachable`` is the error
    the pass met connecting to this target, if it did. It is reported on the
    rows as a connection error here would be, rather than waiting out the same
    timeout a second time.
    """
    run.emitter().event(run.document, "target.started", target=target.name)
    started = time.monotonic()
    required = encryption_required_at(target, config, run.resolved)
    session = None
    try:
        try:
            if unreachable is not None:
                raise unreachable
            # The pass's connection function, so the session the pass asked and
            # the one that applies cannot come to differ.
            session = _open_session(target, run, config)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            reported = _finding(error)
            elapsed = _elapsed(started)
            out.extend(
                _Applied(
                    binding=binding,
                    source=source,
                    outcome=check_states.Outcome(check_states.ERROR, reported.message),
                    changed=False,
                    duration_ms=elapsed,
                    error=reported,
                )
                for binding, source in work
            )
            return

        # Appended one at a time rather than built as a list, so that a fence
        # check failing on the third account leaves the first two in the run's
        # results. `_apply_one` lets a lock error through on purpose, wrapped
        # with the account's row when it had already changed the account.
        for binding, source in work:
            password = _credential(binding)
            refusing = None if refused is None or password is None else refused.get(password)
            if (
                refusing
                and (password in everywhere or binding.target in refusing)
                and (
                    source is not None
                    or binding.target in refusing
                    or _skipped_by_generate(refusing)
                )
            ):
                turned_away = _refused_row(binding, source, refusing, selection=selection)
                out.append(turned_away)
                _account_events(turned_away, run)
                continue
            try:
                record = _apply_one(
                    binding,
                    session,
                    manager=manager,
                    source=source,
                    margin=margin,
                    strategy=strategy,
                    declared=declared,
                    selection=selection,
                    force=force,
                    requested=requested,
                    # Resolved per binding rather than per run: two accounts on one
                    # target can sit on different policies, and only one of them may
                    # have opted into an attribute.
                    attributes=apply_states.attributes_for(config, binding),
                    attributes_at=(
                        f"policies.{apply_states.policy_name_for(config, binding)}.account"
                    ),
                    encryption_required=required,
                    held=refusing or None,
                    rotating=rotating,
                    spend_reach=spend_reach,
                )
            except _StoppedAfterChangeError as stopped:
                # The account the run was working on when it lost the lock had
                # already been changed, so its row goes in with the others. The
                # lock error goes on with its own cause, as if never wrapped.
                out.append(stopped.record)
                _account_events(stopped.record, run)
                raise stopped.lost from stopped.lost.__cause__
            out.append(record)
            _account_events(record, run)
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


def _skipped_by_generate(refusing: Mapping[str, guardrails.Review]) -> bool:
    """Whether some target refuses this credential with a check `creds generate`
    skips for: one no flag waives, check 6, 8 or 9 (#1174).

    Only then has the vault no password because `generate` skipped it. A
    refusal `--force` could waive leaves `generate` staging the password, so
    a credential with no password and only such a refusal has simply not been
    generated, and "run `sopuli creds generate` first" is the right row (#1180).
    """
    return any(
        refusal.check in guardrails.UNWAIVABLE
        for review in refusing.values()
        for refusal in review.refusals
    )


def _turned_away(
    binding: Binding,
    source: Source | None,
    review: guardrails.Review,
    *,
    selection: Selection,
    started: float,
) -> _Applied:
    """The row of an account §4's guardrails refuse, on its own target.

    §4's two cases, and the only thing separating them is how the account got
    into this run. Named: the operator asked for something the tool will not
    do, and a run that reported success would be reporting it for work nobody
    did. Fell inside a broader selection: skipped, and the run does the rest of
    its job.
    """
    turned_away = _turned_away_outcome(binding, review, selection=selection)
    return _Applied(binding, source, turned_away, changed=False, duration_ms=_elapsed(started))


def _turned_away_outcome(
    binding: Binding,
    review: guardrails.Review,
    *,
    selection: Selection,
) -> check_states.Outcome:
    """`REFUSED` where `--account` named the account, `SKIPPED` otherwise, with
    the reason, logged as left alone. `creds apply`'s rows and `creds
    finish-rollover`'s (#1344) both use it."""
    named = selection.names(binding.account)
    turned_away = check_states.Outcome(
        apply_states.REFUSED if named else apply_states.SKIPPED,
        guardrails_reason(review, named=named),
    )
    _left_alone(binding.account, binding.target, turned_away.state, turned_away.detail)
    return turned_away


def _refused_row(
    binding: Binding,
    source: Source | None,
    refusing: Mapping[str, guardrails.Review],
    *,
    selection: Selection,
) -> _Applied:
    """The row of a credential the guardrail pass refused (#872).

    **On a target that refuses it**, the row :func:`_apply_one` would have
    written: `REFUSED` where the operator named the account, which is what the
    exit code reads, and `SKIPPED` otherwise, with that target's own reason.

    **On every other target**, `SKIPPED` whether or not the account was named:
    the account here is not what a guardrail refused. The detail names each
    refusing target and its reason.
    """
    own = refusing.get(binding.target)
    if own is not None:
        named = selection.names(binding.account)
        state = apply_states.REFUSED if named else apply_states.SKIPPED
        detail = guardrails_reason(own, named=named)
    else:
        state = apply_states.SKIPPED
        where = refusing_targets(
            [(name, guardrails_reason(review)) for name, review in refusing.items()]
        )
        detail = f"a guardrail refuses this credential on {where}, so no target was changed"
    _left_alone(binding.account, binding.target, state, detail)
    return _Applied(binding, source, check_states.Outcome(state, detail), changed=False)


def _account_events(record: _Applied, run: Invocation) -> None:
    """One account's progress on the stream, as soon as its target is done with it.

    ``password.applied`` only where the ``ALTER USER`` was issued, carrying the
    document version the value was read at and the account's state -- and nothing
    else, which is the event schema's rule rather than restraint here: the
    schema closes the payload so no later field can carry a value. Then
    ``verification.done`` with the result's own ``verification`` object, where
    one was attempted.

    These are what a stream that dies between the database and the vault shows:
    ``password.applied`` for each changed account and no ``vault.promote`` after
    it is exactly UC-1 §3's ``pending`` state, readable without a document.
    """
    emitter = run.emitter()
    account, target = record.binding.account, record.binding.target
    if record.changed:
        emitter.event(
            run.document,
            "password.applied",
            account=account,
            target=target,
            data={
                "version": None if record.source is None else record.source.version,
                "outcome": record.outcome.state,
            },
        )
    if record.outcome.verification is not None:
        emitter.event(
            run.document,
            "verification.done",
            account=account,
            target=target,
            data=verification_json(record.outcome.verification),
        )


#: What to do about a rollback whose value the server refused (decision #568).
#:
#: Replaces the driver's own hint, which is written for a drawn password and says
#: to draw another -- the one thing a rollback cannot do, since `previous` is the
#: only value it has. Worded for both refusals rather than keyed on `ORA-28007`:
#: a verify function tightened since the rotation refuses `previous` too, and
#: naming a vendor code here would put product knowledge in the command layer.
ROLLBACK_REFUSED_HINT = (
    "a rollback has only the value `previous` holds to send, so nothing was retried and "
    "`current` still holds what the database has. Where the profile restricts reuse, the "
    "way back from a rotation is a rollover window rather than a rollback (UC-1 section 6.3)"
)


class _StoppedAfterChangeError(Exception):
    """A lock lost after the run had changed the account it was working on.

    It carries that account's row with the lock error. The lock error alone would
    lose the row, and the database change would then be in no run document.
    """

    def __init__(self, record: _Applied, lost: LockError) -> None:
        super().__init__(str(lost))
        self.record = record
        self.lost = lost


#: The row's detail when the run lost its lock before `--strategy direct` could
#: close the rollover window it had opened.
WINDOW_LEFT_OPEN = "the run lost its lock before it closed the rollover window"

#: The row's detail when the run lost its lock after setting the password and
#: before verifying it. No check sits there today; this is so that a row is
#: still kept if one is added.
STOPPED_BEFORE_VERIFY = "the password was set, and the run lost its lock before it verified it"

#: A row's clause where `apply` set a rollover rotation's `pending` again and
#: left a retained password as it was, on MySQL (#1224).
WINDOW_KEPT = (
    "a rollover rotation staged this password, so where it reached this target "
    "the previous password still logs in until `sopuli creds finish-rollover`"
)

#: An error row's clause where the run set the password with the old one
#: retained, on MySQL (#1224).
RETAINED_AFTER_ERROR = (
    "where the password was set, the previous one was retained, so both log in "
    "until `sopuli creds finish-rollover`"
)

#: The row's detail when the run lost its lock after the attribute pass changed
#: the account and before the password was set.
STOPPED_BEFORE_PASSWORD = (
    "the run lost its lock after changing this account's attributes and before setting its password"
)


#: Why `apply` left an account alone on a target where it must not log in
#: before a change and the vault has nothing staged (#1223).
NOT_CHECKED_WITHOUT_LOGIN = (
    "not changed: on this target the tool does not log in before a change, so "
    "it cannot tell whether the account already has the vault's `current`, and it "
    "sets a password only for a rotation in flight. `creds check` compares them, "
    "and `creds rotate` changes the password"
)

#: The same, where `creds check` cannot compare them either: SQL Server on a
#: host that is not Linux, where its login is refused too (#1551). Naming it
#: would send the operator to a refusal.
NOT_CHECKED_WITHOUT_LOGIN_OR_CHECK = (
    "not changed: on this target the tool does not log in before a change, so "
    "it cannot tell whether the account already has the vault's `current`, and it "
    "sets a password only for a rotation in flight. `creds rotate` changes the "
    "password"
)


def _skipped_without_login(session: Any) -> str:
    """:data:`NOT_CHECKED_WITHOUT_LOGIN`, or its variant where the session
    says `creds check` cannot compare either (``check_compares``)."""
    if getattr(session, "check_compares", True):
        return NOT_CHECKED_WITHOUT_LOGIN
    return NOT_CHECKED_WITHOUT_LOGIN_OR_CHECK


def _reach_after_change(
    binding: Binding,
    account: str,
    source: Source,
    unattempted: VerifyResult,
    *,
    reaching: Callable[[str, Secret], VerifyResult],
    record: Callable[[Binding, str], str | None],
) -> tuple[VerifyResult, str | None]:
    """MariaDB's answer after a change where no login was made, because another
    account could answer (#1270, decision 5; #1316), and a note for the row.

    A target whose reaching login passed for this ``pending`` in an earlier
    run is confirmed, as ``stored``, with no login: a password shared by
    several targets is promoted only when every one confirms. Otherwise, once
    per ``pending`` and target, the vault mark is written first and one login
    may then reach further. If the mark cannot be written, no login is made, so
    a scheduled `apply` never repeats one. A pass is recorded for later runs.
    If that record fails, this run's row stands, and the note says a later run
    cannot count it: a pass's row is worded from its outcome, which would
    otherwise drop it.
    """
    if apply_states.reach_passed(source, binding.target):
        confirmed = VerifyResult(
            method=VERIFY_NONE, result=STORED, detail=apply_states.CONFIRMED_EARLIER
        )
        return confirmed, None
    if apply_states.reach_spent(source, binding.target):
        return unattempted, None
    unwritten = record(binding, REACH_SPENT)
    if unwritten is not None:
        reason = (
            "the vault mark that spends this `pending`'s reaching login could not be "
            f"written, so no login was made: {unwritten}"
        )
        before = f"{unattempted.detail}; " if unattempted.detail else ""
        return replace(unattempted, detail=f"{before}{reason}"), None
    after = reaching(account, source.value)
    if after.result != PASS:
        return after, None
    try:
        unrecorded = record(binding, REACH_PASSED)
    except LockError as lost:
        # The login was made and passed, so the row says so. The run has lost
        # its lock, and the next fence check, before any further change or the
        # promotion, ends it.
        unrecorded = f"this run lost its lock: {lost}"
    if unrecorded is None:
        return after, None
    return after, (
        f"the vault did not record the pass, so a later run of this `pending` cannot "
        f"count it: {unrecorded}"
    )


def _keep_flags(binding: Binding, session: Any, account: str, marks: _VaultMarks | None) -> bool:
    """Step 1 of a SQL Server change (``02-mssql-privileges.md`` §6.2): the
    login's policy flags, recorded in the vault before the policy goes off.
    Says whether this call wrote the record.

    A record already there is kept and not read again: it holds the flags from
    before an earlier run turned the policy off. Flags that are both off need
    no record, because the change leaves nothing to set back. Raises where the
    flags cannot be kept, so the change is not sent: the session's own
    refusals (a pending ``MUST_CHANGE``, a value version it cannot read), a
    record the tool cannot read, and a vault write that failed.

    The record is read back from the document the write left before the
    change is sent, so a store that keeps it in another shape, such as a
    ``true`` as the string ``"true"``, stops the change while the policy is
    still on, not at step 4 with it off. The write already reads the document
    again (:meth:`_VaultMarks._write`), so this costs no further read. Where
    that read failed, the write's own patch stands in, and this check passes.
    """
    flags = session.policy_flags(account)
    if marks is None or binding.secret is None:
        raise InternalFaultError(
            f'target "{binding.target}" needs the vault to keep the login\'s policy '
            "flags while its policy is off, and this run cannot write them",
            hint="this is a fault in sopuli: the run gave the change no vault to write to",
        )
    if marks.flags_recorded(binding) is not None:
        return False
    if not flags.check_policy and not flags.check_expiration:
        return False
    unwritten = marks.record_flags(binding, flags)
    if unwritten is not None:
        raise DriverError(
            "the vault did not record the login's policy flags, so no change was sent: "
            f"{unwritten}",
            hint="fix what stopped the vault write, then run again: nothing on the login changed",
        )
    # Raises PolicyFlagsUnreadableError for a record of the wrong shape.
    if marks.flags_recorded(binding) != flags:
        raise DriverError(
            "the vault did not read back the login's policy flags as they were written, "
            "so no change was sent",
            hint=(
                "nothing on the login changed; this store cannot keep the record, so keep "
                "SQL Server credentials in another store"
            ),
        )
    return True


def _restore_flags(binding: Binding, session: Any, account: str, marks: _VaultMarks) -> bool:
    """Step 4 of a SQL Server change: the recorded flags set back on the
    login, behind the fence, and the record removed. Also run as soon as the
    login is read, so that a run that stopped part way is finished whatever
    this run then does with the login. Says whether there was a record.
    Raises where the flags could not be set back, or the record not removed,
    so the row says so and the record stays."""
    recorded = marks.flags_recorded(binding)
    if recorded is None:
        return False
    marks.manager.check(_lock_key(binding))
    session.restore_policy(account, recorded)
    unremoved = marks.remove_flags(binding)
    if unremoved is not None:
        raise DriverError(
            "the login's policy flags were set back, and the vault did not remove its "
            f"record of them: {unremoved}",
            hint=(
                "the next run sets the same flags again and removes the record; fix what "
                "stopped the vault write first"
            ),
        )
    return True


#: A row's clause where `apply` set back the flags of a change an earlier run
#: did not finish (#1551).
FLAGS_RESTORED = (
    "the login's CHECK_POLICY and CHECK_EXPIRATION were set back from the vault's "
    "record, which an earlier run left when it stopped before setting them back"
)


def _with_leftover(outcome: check_states.Outcome, leftover: str | None) -> check_states.Outcome:
    """``outcome`` with :data:`FLAGS_RESTORED` added where this run set back a
    leftover record's flags."""
    if leftover is None:
        return outcome
    before = f"{outcome.detail}; " if outcome.detail else ""
    return replace(outcome, detail=f"{before}{leftover}")


def _verify_before_change(
    session: Session, account: str, secret: Secret, margin: int, *, attempts: int
) -> VerifyResult | None:
    """The login before a change that shows whether one is needed, or ``None``
    where the driver says a login must not be spent there.

    MySQL says so (#1223): a wrong login during a rotation can block an account
    with ``FAILED_LOGIN_ATTEMPTS 1`` for days, a new password does not clear the
    block, and the tool reads the setting only on 9.7.4 and later, under an
    optional grant, for `creds check`'s guard (#1515). MariaDB says so too (#1270,
    decision 4): a failure counts toward ``max_password_errors``, which the
    tool cannot read either. SQL Server says so on a Windows host, and on one
    that names no platform (#1551): a wrong password counts toward a lockout
    threshold that ``LOGINPROPERTY`` does not give. Without the login there is
    no answer, so a
    `pending` is set, and a `current` is left alone
    (:data:`NOT_CHECKED_WITHOUT_LOGIN`).
    """
    if not getattr(session, "verifies_before_change", True):
        return None
    return session.verify_password(
        account, secret, method=VERIFY_LOGIN, lockout_margin=margin, attempts=attempts
    )


def _apply_one(
    binding: Binding,
    session: Any,
    *,
    manager: LockManager,
    source: Source | None,
    margin: int,
    strategy: str | None,
    declared: frozenset[str],
    selection: Selection,
    attributes: AccountAttributes,
    attributes_at: str = "account",
    force: bool = False,
    requested: str | None = None,
    encryption_required: str | None = None,
    held: Mapping[str, guardrails.Review] | None = None,
    rotating: bool = False,
    spend_reach: _VaultMarks | None = None,
) -> _Applied:
    """One account in one target: ask, change if needed, ask again.

    ``spend_reach`` records a result in the vault mark of a staged ``pending``'s
    reaching login on this binding's target (#1316, :func:`_vault_marks`), and
    returns ``None``, or why it could not. Without it no login reaches further
    (:func:`_reach_after_change`). It also keeps a SQL Server login's policy
    flags (:func:`_keep_flags`, :func:`_restore_flags`); without it such a
    login is not changed.

    ``rotating`` is set by the `creds rotate` run that staged the ``pending``.
    Only that run opens a window the tool must open itself, on MySQL
    (:func:`sopuli.strategy.old_password`).

    ``held`` is set where the guardrail pass refused this credential on other
    targets (#872), mapping each to its review. The account is still read and
    asked by login, but never changed: a target an earlier run already moved to
    the staged password reports that, confirmed, so the promotion stays held
    back and W050 is raised again, and a missing or locked account is reported
    as what it is. Otherwise the row is :func:`_refused_row`'s.

    UC-1 §5's flow with its two verifications, and the budget declared once:
    ``attempts=2`` says how many logins this run intends against this account, so
    the lockout guard reserves both before spending the first. Asking for one and
    then asking again would let a run spend two attempts on a counter the guard
    was protecting from spending two.

    ``strategy`` is ``None`` for the default, which is resolved **per account**:
    two accounts in one database can sit on different profiles, and only one of
    them may grant a rollover window. An explicit one has already been refused
    where it could not run (:func:`_check_strategy`), so by here it
    is a regime this account can honour.

    **The fence is re-read immediately before every mutating call** (UC-1 §8), and
    narrowed to this account's own document: that is the lock the change is about to
    be made under, and checking the run's other twenty would be twenty store reads
    to establish nineteen facts nothing here is about to act on. *Every* matters:
    the attribute pass and the rollover close are mutations too, and each carries
    its own check rather than resting on the distance to the one before
    `set_password`.

    *Call*, not *statement*: `apply_attributes` may issue both an
    `ACCOUNT UNLOCK` and a `PROFILE` change under one check. The check is per
    driver call because that is the granularity the fence can have -- a run
    cannot re-read a vault between two statements the driver sends -- and the
    guarantee is that no call begins on a lock this run has lost.

    **A lock error is never a per-account finding.** Everything else that goes
    wrong with one account is a row in the table and the run carries on, which is
    exactly the wrong answer to a takeover: it would turn "somebody else owns this
    estate now" into a footnote and apply to the next account anyway. So it is
    re-raised ahead of the catch-all, and the run ends. Where this account had
    already been changed, the error goes out inside :class:`_StoppedAfterChangeError`
    with the account's row, so the run document still records the change.

    ``encryption_required`` is the key that requires an encrypted connection to
    this target, or ``None`` (#857). Where it is set, the connection is read
    after the guardrail review and before anything touches the account, and a
    row is refused rather than sent in clear. :func:`_require_encryption` has
    normally refused the run before this.

    **UC-1 §5's attributes are enforced before the first login**, and only where the
    policy declared one. Before, because an unlock is what makes the login worth
    attempting at all -- a locked account refuses every one of them -- and after the
    guardrail review, because §4 decides whether this account may be touched and an
    unlock is touching it.

    **A guardrail refusal is a `SKIPPED` row and never an error** (§4). It is the
    one case where the tool declining to act is the tool working: the run does the
    rest of its job and the account carries its reason. ``declared`` is the config's
    whitelist for check 1, and it is the **unfiltered** set on purpose -- a selector
    narrows what a run touches and cannot un-declare an account (invariant 5), so
    passing the filtered estate would let `--select` change the answer to "is this
    account allowed at all".
    """
    started = time.monotonic()
    before = None
    overridden: tuple[guardrails.Refusal, ...] = ()
    caveats: tuple[guardrails.Caveat, ...] = ()
    enforced: tuple[AttributeChange, ...] = ()
    issued = False
    old_password = OLD_DISCARD
    reuse: UserState | None = None
    sent: Encryption | None = None
    outcome: check_states.Outcome | None = None
    after_user: UserState | None = None
    kept_caveat: str | None = None
    lockout: str | None = None

    def changed_row(
        final: check_states.Outcome, now: UserState, *, error: Error | None = None
    ) -> _Applied:
        """The row of an account whose password this run set.

        One construction for the normal end and for a lock lost after the
        change, so a field added to one cannot be missing from the other.
        """
        return _Applied(
            binding,
            source,
            final,
            changed=True,
            verified_before=before,
            rollover=_rollover_json(now, session.scope()),
            overridden=overridden,
            caveats=caveats,
            attributes=enforced,
            duration_ms=_elapsed(started),
            error=error,
            reuse=reuse,
            encryption=sent,
            rollover_caveat=kept_caveat,
            lockout_ended=lockout,
        )

    try:
        user = session.describe_user(binding.account)
        # SQL Server (#1551): flags an earlier run recorded and did not set back
        # are set back first, so that no path below can leave the policy off.
        # A change below records them again before it turns the policy off.
        leftover = None
        if (
            user is not None
            and spend_reach is not None
            and getattr(session, "keeps_policy_flags", False)
            and _restore_flags(binding, session, user.name, spend_reach)
        ):
            leftover = FLAGS_RESTORED
            user = session.describe_user(binding.account) or user
        # Whether the advice for a locked account may be to declare the unlock:
        # a target without the capability refuses that at plan time. Read only
        # for a locked account, so a failed scope read cannot turn a missing or
        # open account's row into an error.
        unlockable = user is None or not user.locked or session.scope().supports(ACCOUNT_LOCK_STATE)
        # Whether a new password ends an expiry here. Read only for an expired
        # account, for the same reason.
        expiry_cleared = (
            user is None or not user.expired or session.scope().supports(EXPIRE_PASSWORD)
        )
        if source is None and user is not None and guardrails.server_reserved(user):
            # An account the guardrails refuse whatever is granted has no
            # password in the vault when `creds generate` skipped it (#1174).
            # Its refusal is the cause, so the guardrails answer for it rather
            # than "run generate first", which would only be skipped again.
            return _turned_away(
                binding,
                source,
                guardrails.review(user, declared=declared, force=force),
                selection=selection,
                started=started,
            )
        if source is None and user is not None and held and _skipped_by_generate(held):
            # The same, for a target that does not refuse the account itself:
            # another target of the password does, with a check `generate`
            # skips for, so it skipped the password on every target (#1180). A
            # missing account is not this case, and is reported as missing.
            return _refused_row(binding, source, held, selection=selection)
        # SQL Server on a host that is not Linux (#1551): the change itself
        # ends a lockout after failed logins, so such a login goes ahead, and
        # the row names the lock it ended (`SOPULI-W077`).
        lockout = _lockout_the_change_ends(session, user, source)
        settled = apply_states.settled_before_acting(
            user,
            source,
            requested=requested,
            unlock=attributes.unlock or lockout is not None,
            unlockable=unlockable,
            expiry_cleared=expiry_cleared,
        )
        if settled is not None:
            settled = _with_leftover(settled, leftover)
            _left_alone(binding.account, binding.target, settled.state, settled.detail)
            return _Applied(binding, source, settled, changed=False, duration_ms=_elapsed(started))
        if user is None or source is None:
            # Unreachable: `settled_before_acting` returns an outcome for both.
            # Restated rather than assumed, because a fall-through here would
            # decide a mutation on a value nobody checked.
            raise ValueError(f"nothing to apply for {binding.account!r} and no reason given")

        # §4's account guardrails, before the first login rather than before the
        # statement. Two reasons for the position: a refused account must cost no
        # login attempt, and `describe_user` above has already read every fact the
        # checks need -- so this is free where the alternative would have been
        # another round trip.
        review = guardrails.review(user, declared=declared, force=force)
        if not review.permitted:
            return _turned_away(binding, source, review, selection=selection, started=started)
        overridden = review.overridden
        # §4's third answer, carried on the accounts this run went on to act on. Not
        # on the refused ones above: an account the guardrails turned away was not
        # touched, so what an unread check might have said about it changes nothing.
        caveats = review.caveats

        # The connection this account's password would cross (#857), read before
        # the attribute pass or a login touches the account. The plan-time read
        # refused the run before this unless it could not reach the target.
        refusal = (
            None
            if encryption_required is None
            else _unencrypted(
                session.scope().encryption, target=binding.target, location=encryption_required
            )
        )
        if refusal is not None:
            reported = _finding(refusal)
            _left_alone(binding.account, binding.target, check_states.ERROR, reported.message)
            return _Applied(
                binding,
                source,
                check_states.Outcome(check_states.ERROR, reported.message),
                changed=False,
                overridden=overridden,
                caveats=caveats,
                duration_ms=_elapsed(started),
                error=reported,
            )

        if held:
            # Refused elsewhere by the guardrail pass: read, never change, and
            # before the attribute pass, which is a change too. One login. Asked
            # again without the unlock first: the attribute pass will not run, so
            # a locked account stays locked and is reported as that.
            locked = apply_states.settled_before_acting(
                user,
                source,
                requested=requested,
                unlockable=unlockable,
                expiry_cleared=expiry_cleared,
            )
            if locked is not None:
                _left_alone(binding.account, binding.target, locked.state, locked.detail)
                return _Applied(
                    binding, source, locked, changed=False, duration_ms=_elapsed(started)
                )
            before = _verify_before_change(session, user.name, source.value, margin, attempts=1)
            done = (
                None
                if before is None
                else apply_states.already_applied(user, before, source=source)
            )
            if done is not None:
                _left_alone(binding.account, binding.target, done.state, done.detail)
                return _Applied(
                    binding,
                    source,
                    done,
                    changed=False,
                    verified_before=before,
                    rollover=_rollover_json(user, session.scope()),
                    overridden=overridden,
                    caveats=caveats,
                    duration_ms=_elapsed(started),
                )
            return _refused_row(binding, source, held, selection=selection)

        # `--strategy rollover`, asked again of this connection before anything
        # changes here, the attributes included: the pre-flight passes over a
        # target it could not reach, and that is not a way past it. The driver's
        # own refusal, so its hint and its profile check are the pre-flight's.
        if strategy == strategies.ROLLOVER:
            session.require_rollover(user.name)
            _refuse_tool_window(strategy, user, target=binding.target, rotating=rotating)

        if attributes.requested():
            # Fenced like every other mutation (P5). `apply_attributes` issues
            # `ALTER USER ... ACCOUNT UNLOCK` and `ALTER USER ... PROFILE` -- a
            # smaller blast radius than a password, and still a database change this
            # run must not make on a lock it no longer holds. The next check is the
            # one just before `set_password`, after the login, so without this one
            # the attribute change would be unfenced.
            manager.check(_lock_key(binding))
            # Asked again of the connection that enforces it, as encryption is:
            # the plan-time check passes over a target it could not reach, and
            # that is not a way past it (#1072).
            refusal = _attribute_refusal(
                session.scope(),
                _needs_of(attributes, attributes_at),
                target=binding.target,
            )
            if refusal is not None:
                raise refusal
            # The driver decides what still needs doing and reports a row either
            # way, which is where invariant 9 lives for these: an account that is
            # already unlocked is `changed: false` rather than an absent action.
            enforced = session.apply_attributes(user.name, attributes)
            if any(change.changed for change in enforced):
                user = session.describe_user(binding.account) or user
            # Asked again, and this time with no permission to unlock. The first
            # call let the run *reach* the attribute pass; this one is about the
            # state that pass left behind, and an account still locked here is one
            # whose password must not be changed after all. A lockout the change
            # itself ends is the exception, asked again of the state read now.
            lockout = _lockout_the_change_ends(session, user, source)
            blocked = apply_states.settled_before_acting(
                user,
                source,
                requested=requested,
                unlock=lockout is not None,
                unlockable=unlockable,
                expiry_cleared=expiry_cleared,
            )
            if blocked is not None:
                _left_alone(binding.account, binding.target, blocked.state, blocked.detail)
                return _Applied(
                    binding,
                    source,
                    blocked,
                    changed=False,
                    attributes=enforced,
                    overridden=overridden,
                    caveats=caveats,
                    duration_ms=_elapsed(started),
                )

        regime = strategy or strategies.default_for(session.scope(), user)
        before = _verify_before_change(session, user.name, source.value, margin, attempts=2)
        if before is not None:
            done = apply_states.already_applied(user, before, source=source)
        elif source.stage == CURRENT:
            # No login to show whether a change is needed, and a change on every
            # run would reset the server's password expiry, fill its history and
            # empty its fast-auth cache (#1223). Only a rotation's `pending`, or a
            # rollback's `previous`, is set.
            done = check_states.Outcome(apply_states.SKIPPED, _skipped_without_login(session))
        else:
            done = None
        if done is not None:
            done = _with_leftover(done, leftover)
            _left_alone(binding.account, binding.target, done.state, done.detail)
            return _Applied(
                binding,
                source,
                done,
                changed=False,
                verified_before=before,
                rollover=_rollover_json(user, session.scope()),
                attributes=enforced,
                # Reported on the no-op path too. The waiver was granted and the
                # tool went on to touch an account §4 would have refused -- that
                # it turned out to need no change is a fact about the estate, not
                # about what was overridden, and an audit trail that recorded the
                # override only when something happened would be missing exactly
                # the runs somebody skims looking for `--force`.
                overridden=overridden,
                caveats=caveats,
                duration_ms=_elapsed(started),
            )

        if source.stage == PREVIOUS and reuse_restricted(
            user.password_reuse_max, user.password_reuse_time
        ):
            # Decision #568. Here and not earlier: a rollback that turned out to be
            # in place already, or that the guardrails turned away, never met the
            # reuse history, and a warning about a statement nobody sent is noise.
            reuse = user
        manager.check(_lock_key(binding))
        keeps_flags = getattr(session, "keeps_policy_flags", False)
        # SQL Server (#1551): the flags go in the vault before the change
        # turns the policy off, and nothing is sent if they cannot.
        recorded_now = keeps_flags and _keep_flags(binding, session, user.name, spend_reach)
        # Read before the call, and kept on a failure only where the statement
        # went out (`_carried`): a statement the server refuses has still
        # carried the password across the network, and one the driver refused
        # first has not.
        sent = session.scope().encryption
        old_password = strategies.old_password(
            regime, user, source.stage, rotating=rotating, marked=source.rollover
        )
        # The vault's `current`, for a driver that keeps an old password only by
        # being sent it again (MariaDB, #1271). Passed only when one is kept.
        keeping = old_password in (OLD_RETAIN, OLD_KEEP)
        try:
            set_result = session.set_password(
                user.name,
                source.value,
                old_password=old_password,
                previous=source.replaces if keeping else None,
            )
        except Exception as refused_first:
            if recorded_now and spend_reach is not None and not _carried(refused_first):
                # The statement never left: the policy is as step 1 read it, so
                # the record this run wrote is taken back, and a later change of
                # the flags by hand is not undone by a stale one. Where it may
                # have left, the record stays for the next run (§6.2).
                with suppress(Exception):
                    spend_reach.remove_flags(binding)
            raise
        retained, discarded = set_result.retained, set_result.discarded
        # From here on the database holds the new password whatever else fails, and
        # the row has to say so: an error in the re-read or the verification below
        # must not be reported `changed: false`, which would hide a mutated database
        # from the summary, the document and `password.applied` alike.
        issued = True
        # Re-read the account rather than reusing what was read before the change:
        # `EXPIRED` clears when a password is set, a rollover window opens, and a
        # lock may have arrived in between. The state reported has to be the one
        # that is true now.
        after_user = user
        try:
            after_user = session.describe_user(binding.account) or user
            after = session.verify_password(
                after_user.name,
                source.value,
                method=VERIFY_LOGIN,
                lockout_margin=margin,
                attempts=2,
            )
            reaching = getattr(session, "verify_reaching", None)
            unrecorded = None
            if not after.attempted and reaching is not None and spend_reach is not None:
                after, unrecorded = _reach_after_change(
                    binding, after_user.name, source, after, reaching=reaching, record=spend_reach
                )
            if after.result == UNAVAILABLE:
                # MySQL, for an account no login can reach (#1223): the server's
                # record of the change stands in for the login, as `stored`. A
                # driver without the method has nothing weaker to offer.
                confirm = getattr(session, "confirm_change", None)
                stored = confirm(after_user.name) if confirm is not None else None
                if isinstance(stored, VerifyResult):
                    after = stored
        except Exception:
            if keeps_flags and spend_reach is not None:
                # Where the login raised, the flags are set back too, so the
                # policy is not left off. The login's error is the one the row
                # reports: a failed restore here leaves the record, which the
                # next run sets back.
                with suppress(Exception):
                    _restore_flags(binding, session, after_user.name, spend_reach)
            raise
        if keeps_flags and spend_reach is not None:
            # Step 4, after the login, which ran while the policy was off so
            # that a failure counted toward no lockout (§6.2).
            _restore_flags(binding, session, after_user.name, spend_reach)
            after_user = session.describe_user(binding.account) or after_user
        outcome = _with_leftover(apply_states.after_change(after_user, after), leftover)
        if unrecorded is not None:
            outcome = replace(outcome, detail=f"{outcome.detail}; {unrecorded}")
        if retained:
            # MySQL (#1224): the server cannot say a password is retained, and
            # the driver says this call retained one, so the row says so.
            after_user = replace(after_user, rollover_active=True)
            outcome = apply_states.window_opened(outcome)
        elif old_password == OLD_KEEP:
            # A rollover rotation's `pending`, set again (#1224): where that
            # rotation reached this target, its old password still logs in.
            outcome = replace(outcome, detail=f"{outcome.detail}; {WINDOW_KEPT}")
        elif discarded and after_user.rollover_active is None:
            # The driver ended any retained password and cannot read the
            # window, so the row says none is open (#1254).
            after_user = replace(after_user, rollover_active=False)
        if set_result.caveat and apply_states.is_confirmed(outcome.state):
            # What the kept password will not do (#1271, `SOPULI-W064`): on
            # MariaDB, PyMySQL on an `ed25519` account. Only where the change
            # was confirmed, so the window it describes is the one in place.
            kept_caveat = set_result.caveat
            outcome = replace(outcome, detail=f"{outcome.detail}; {kept_caveat}")

        if strategies.closes_window(regime, after_user) and apply_states.is_confirmed(
            outcome.state
        ):
            # `--strategy direct`, and only now. Closing the window before the
            # change was confirmed would leave an account whose old password has
            # stopped working and whose new one is not known to work -- the one
            # state worse than the grace period `direct` exists to avoid.
            #
            # Checked again rather than resting on the check before `set_password`.
            # A DDL, a `describe_user` and a login with `attempts=2` sit between the
            # two, so the window is real -- but the reason is the rule rather than
            # the size of the window: `creds finish-rollover` fences this same call,
            # and one operation cannot encode two different rules about whether the
            # fence applies to it.
            manager.check(_lock_key(binding))
            # The password just set is the one to keep (#1271).
            session.finish_rollover(after_user.name, current=source.value)
            after_user = session.describe_user(binding.account) or after_user
            outcome = apply_states.after_change(after_user, after)
    except LockError as lost:
        # See the docstring: the run is over, and turning that into one account's
        # ERROR row would let the loop apply the next account under a lock this
        # run no longer holds -- the outcome the fence exists to prevent, reached
        # through the error handler instead of past the check.
        if issued:
            # The password is set, so the row says so whatever else the run had
            # reached. Two checks follow `set_password` and reach here: the one
            # before writing the `spent` mark (#1316), with no outcome yet, and
            # the one before `finish_rollover`, where the outcome is known and
            # the window is open. The one before the `passed` mark is caught in
            # `_reach_after_change`, because the login has already passed.
            if outcome is None:
                stopped = check_states.Outcome(check_states.ERROR, STOPPED_BEFORE_VERIFY)
            else:
                stopped = check_states.Outcome(
                    outcome.state, f"{outcome.detail}; {WINDOW_LEFT_OPEN}", outcome.verification
                )
            raise _StoppedAfterChangeError(
                changed_row(
                    stopped,
                    after_user or user,
                    error=_as_error(lost) if outcome is None else None,
                ),
                lost,
            ) from lost
        if any(change.changed for change in enforced):
            # Unlocked or moved to another profile, and the password not set.
            raise _StoppedAfterChangeError(
                _Applied(
                    binding,
                    source,
                    check_states.Outcome(check_states.ERROR, STOPPED_BEFORE_PASSWORD),
                    changed=False,
                    verified_before=before,
                    overridden=overridden,
                    caveats=caveats,
                    attributes=enforced,
                    duration_ms=_elapsed(started),
                    error=_as_error(lost),
                ),
                lost,
            ) from lost
        raise
    except Exception as error:  # noqa: BLE001 -- a per-account finding
        reported = _finding(error)
        refused = getattr(error, "regenerate", False)
        if refused and source is not None and source.stage == PREVIOUS:
            # The driver's hint for a refused value is "draw another", which a
            # rollback cannot do: it has one value to send and it sent it.
            reported = replace(reported, hint=ROLLBACK_REFUSED_HINT)
        if old_password == OLD_RETAIN and (issued or _carried(error)):
            # MySQL (#1224): the server cannot say a password is retained, so
            # the row is the only place that says the old one still logs in. A
            # statement that failed after it was sent may have been applied.
            reported = replace(reported, message=f"{reported.message}; {RETAINED_AFTER_ERROR}")
        return _Applied(
            binding,
            source,
            check_states.Outcome(check_states.ERROR, reported.message),
            changed=issued,
            verified_before=before,
            # Empty where the failure came before the review, which is why both
            # are initialised above rather than assigned only on the path that
            # runs. An attribute that was enforced before the failure stays on the
            # row: it happened, and a row that dropped it would leave a mutation
            # this run made in no document at all.
            overridden=overridden,
            caveats=caveats,
            attributes=enforced,
            duration_ms=_elapsed(started),
            error=reported,
            # Asked of the exception, which is the only place the answer exists:
            # `_as_error` builds the run document's `Error` and keeps what the
            # contract emits, and this is a question the tool asks itself.
            refused=refused,
            reuse=reuse,
            encryption=sent if issued or _carried(error) else None,
            # The statement that ends the lockout was accepted, or may have
            # been, whatever failed after it: as for `encryption`.
            lockout_ended=lockout if issued or _carried(error) else None,
        )

    return changed_row(_with_regime(outcome, regime, after_user), after_user)


def _lockout_the_change_ends(
    session: Any, user: UserState | None, source: Source | None
) -> str | None:
    """:func:`_ends_lockout`, asked of this session."""
    return _ends_lockout(getattr(session, "change_ends_lockout", False), user, _stage_of(source))


def _stage_of(source: Source | None) -> str | None:
    return None if source is None else source.stage


def _ends_lockout(ends: bool, user: UserState | None, stage: str | None) -> str | None:
    """The status of a lockout that a change ends on a target, or ``None``.

    SQL Server on a host that is not Linux (``ends``, the session's
    ``change_ends_lockout``, #1551): a login locked out after failed logins,
    and not disabled by a person, goes ahead with the change, because the
    change turns ``CHECK_POLICY`` off, which ends the lockout
    (``02-mssql-privileges.md`` §6.2, WP4). Only where a change would be sent:
    a ``current`` there is set by no change, so its lockout stays and is
    reported ``LOCKED``. Every other driver, and a lock somebody set, keeps
    :func:`apply_states.settled_before_acting`'s ``LOCKED``."""
    if not ends or stage is None or stage == CURRENT:
        return None
    if user is None or not user.locked or user.deliberately_locked:
        return None
    return user.status


def _attribute_intent(config: Config) -> list[str]:
    """UC-1 §5's attributes this run may enforce, for the plan.

    ``intent`` applies to every unit -- :func:`sopuli.plan.build` is explicit
    about that -- and an attribute is declared per policy, so what this adds is
    what the *run* may do rather than what it will do to each account. That is
    already what an intent is: `password_set` is listed by every apply and issued
    only where the database does not already hold the password.

    Emitted only where something declared it, so an estate that has opted into
    nothing produces exactly the plan it produced before. That is the half worth
    getting right: `--dry-run` on an estate that would unlock an account has to
    say so, and one that would not must not imply it might.
    """
    attributes = [apply_states.attributes_for(config, binding) for binding in config.bindings]
    intent = []
    if any(one.unlock for one in attributes):
        intent.append(ACCOUNT_UNLOCK)
    if any(one.profile is not None for one in attributes):
        # Whether it would *move* an account needs the database and this is built
        # before anything connects, so what the plan says is that the run may set
        # a profile -- which is what an intent is. `password_set` is listed by
        # every apply and issued only where the database does not already hold the
        # password, on the same reading.
        intent.append(ATTRIBUTE_SET)
    return intent


def _declared_accounts(run: Invocation) -> frozenset[str]:
    """Every account the configuration declares, before any selector narrowed it.

    §4 check 1 asks whether the config declares this account at all, and
    invariant 5 says selectors filter the declared set rather than extend it --
    so the question is about the *file*, not about this run's slice of it. Taking
    the filtered estate would make `--select` able to change the answer, which is
    the one thing a whitelist must not have.

    In practice check 1 cannot fire from a mutating verb today: the bindings a run
    acts on are built from the same file. It is run anyway rather than assumed,
    because "enforced by construction" is a property of today's call graph and
    not of the guardrail.
    """
    return frozenset(binding.account for binding in run.config.bindings)


def guardrails_reason(review: guardrails.Review, *, named: bool = False) -> str:
    """Why an account was refused, in one line, naming every check that objected.

    Every refusal rather than the first: an operator clearing these is going to
    have to deal with all of them, and a message that revealed them one run at a
    time would be three runs to learn one fact. The checks are already ordered by
    §4's numbering, which is the order they read in.

    ``named`` adds what to do about it, and only there. An account that fell
    inside a broad selection needs no advice -- the run carried on and the row is
    informational -- while an operator who typed `--account DBSNMP` asked for
    this specific thing and is owed the sentence that says how to get it.
    """
    reasons = "; ".join(refusal.reason for refusal in review.refusals)
    if not named:
        return reasons
    # Saying "--force" for a check no flag reaches would send an operator to a
    # flag that is going to refuse them again. The first such check in §4's
    # order picks the remedy.
    remedy = next(
        (UNWAIVABLE_REMEDIES[one.check] for one in review.refusals if not one.overridable),
        "pass --force to override, which is recorded",
    )
    return f"{reasons} -- you named this account, so the run stopped short: {remedy}"


#: What to do about each check that no flag waives, by check. One entry for each
#: member of :data:`guardrails.NEVER_WAIVED`, which a test holds it to.
UNWAIVABLE_REMEDIES = {
    guardrails.DECLARED: "declare it in `accounts:` first; no flag extends the whitelist",
    guardrails.SUPERUSER: "this tool does not change a superuser; leave it out of the config",
    guardrails.RESERVED: (
        "this tool does not change a role the server reserves; leave it out of the config"
    ),
    guardrails.GLOBAL_PRIVILEGE: (
        "this tool does not change an account with a global privilege; narrow its grants "
        "to its own schema, or leave it out of the config"
    ),
}


def _with_regime(
    outcome: check_states.Outcome, regime: str, user: UserState
) -> check_states.Outcome:
    """The outcome, plus what the regime did that it does not already say.

    Only `direct` adds anything: `rollover` reaches `ROLLOVER_ACTIVE`, whose own
    sentence says the previous password still authenticates, and `staged` is an
    ordinary password change. Appending a clause for all three would put the same
    fact in the row twice for two of them.
    """
    extra = strategies.extra_detail(regime, user)
    if extra is None:
        return outcome
    return check_states.Outcome(outcome.state, f"{outcome.detail}; {extra}", outcome.verification)


def _rollover_json(user: UserState, scope: Scope) -> dict[str, Any]:
    """``results[].rollover``: the window, and the profile that decides it.

    Emitted for every account this run acted on rather than only for the ones
    with an open window, because the *absence* of one is the answer to "did the
    old password stop working just now" -- and ``profile_rollover_time`` beside
    it says whether that was the regime asked for or the only one available.

    ``active`` is left out where the window cannot be read, on MySQL (#1254):
    ``false`` would say no old password works when one may.
    """
    found: dict[str, Any] = {"profile_rollover_time": user.rollover_time}
    if not windows.active_unknown(user, supported=scope.supports(PASSWORD_ROLLOVER)):
        found["active"] = bool(user.rollover_active)
    if user.rollover_ends_at is not None:
        # Omitted rather than null: the schema types `ends_at` as a timestamp and
        # not as a nullable one, and there is no deadline to report when no
        # window is open. `active: false` already says that.
        # Through `as_utc`: `to_rfc3339` reads a naive value as the machine's
        # local time, and an Oracle `DATE` is naive.
        found["ends_at"] = to_rfc3339(as_utc(user.rollover_ends_at))
    return found


def _admin_reader(target: ExpandedTarget, run: Invocation, config: Config) -> RefReader:
    """Read a target's `method: vault` admin credential through its store.

    This is the `read_ref` supplier :func:`sopuli.admin.resolve` takes. Without it,
    `_read_ref`'s "no store was available here" -- the branch its own hint calls *a
    caller that supplied no reader* -- would be the only reachable one, and `method:
    vault` would fail on every run of every verb. `prompt` has a supplier of its
    own; `vault` is the source P2 ranks highest of the three that need something
    from this machine.

    **Everything happens inside the closure, and that is the design.**
    :func:`sopuli.admin.resolve` calls this only on the ``vault`` branch, so a
    target authenticating by wallet, prompt or variable never resolves a store
    name and never opens a socket -- which is the first consequence that module's
    docstring claims for taking its sources as suppliers, and it would stop being
    true the moment this function did any work eagerly. ADR-006's "base opens no
    sockets" is the same property one layer down.

    **One client per store per run**, through :attr:`Invocation.stores`. An
    estate of thirty-four targets sharing one vault authenticates once, which is
    the rule :func:`_stores_for` states -- and thirty-four authentications would
    also be thirty-four entries in that vault's audit log for one scheduled run.

    That cache is the **run's**, not this function's. A per-admin cache would make
    the rule true within this reader and false across the run: a config keeping its
    admin credential and its application documents in one vault -- the ordinary
    arrangement -- would open that vault twice, once here and once for the bindings.
    Sharing one map keyed on the store name is what makes the sentence above hold,
    and it is safe because every client is built identically from the ``vaults:``
    entry and the run's token file.

    **Which store** is still resolved through the admin ref's own chain, and that
    is the half worth keeping separate: a run may authenticate to a database from
    one vault while mastering its accounts in another. What is shared is the
    client for a name, never the decision about which name.
    """

    def read(ref: SecretRef) -> Secret:
        name = admin_store_name(target, ref, config=config, env=os.environ)
        if name is None:
            raise AdminCredentialError(
                f"target {target.name!r} authenticates from a vault, and nothing says which one",
                at=declared_at(target, "admin").key("auth").key("secret"),
                # Every link of `admin.store_name`'s chain, including the
                # profile: an operator who supplies the store through `--profile`
                # is doing something the chain allows, and a hint that omitted it
                # would send them to change something else instead.
                hint=(
                    f"put a prefix on the ref (`{ref}` -> `vault-dev:{ref}`), or name a "
                    f"store on the target's `vault:`, or set `defaults.vault`, "
                    f"${DEFAULT_STORE_VARIABLE}, or the active profile's `vault:`"
                ),
            )
        # Before the store is opened: a name OCI cannot hold is the file's
        # fault, and the key path says where to fix it (#1145). A binding's
        # ref is checked at load; this one's store may come from the run.
        if any(vault.type == "oci" for vault in config.vaults if vault.name == name):
            check_oci_name(
                ref,
                at=declared_at(target, "admin").key("auth").key("secret"),
                read_only=True,
            )
        # §10 on a store the run chose (#1435). Commands that plan through
        # `binding_stores.complete` were refused there; this is the backstop for
        # the rest, still before the store is opened.
        binding_stores.refuse_non_production_admin_stores(config, [target], env=os.environ)
        store = _stores_for({name}, config, run=run)[name]
        stored = read_secret(store, ref)
        if stored is None:
            # An empty path is the operator's mistake rather than a store failure,
            # so it is worded as one: the store answered, and what it answered was
            # that there is nothing there. `read_secret` returns `None` for every
            # way of finding nothing -- no document, no field, no key -- and they
            # have one remedy here, which is to go and look at the path.
            raise AdminCredentialError(
                f"target {target.name!r} authenticates from {name!r}, and there is "
                f"nothing at {str(ref)!r}",
                at=declared_at(target, "admin").key("auth").key("secret"),
                hint=(
                    "the store answered and the path is empty -- check the ref's path, "
                    "its field, and that this run's token may read it"
                ),
            )
        return stored.value

    return read


def _admin_credential(target: ExpandedTarget, run: Invocation, config: Config) -> AdminResolved:
    """Resolve one target's admin credential, and record where it came from.

    The one place either happens, so that the reporting cannot be forgotten at a
    call site -- which is invariant 2's structural argument applied to
    *provenance* rather than to the value. :class:`~sopuli.admin.Resolved`
    classifies and does not decide; this is the caller its docstring names, and
    there is one of it rather than three.

    **At most one entry per target per run.** A target can be resolved twice in
    one run -- ``creds apply --strategy`` pre-flights the estate and then applies
    to it, over two connections -- and the fact being reported is a property of
    the target's *configuration*, which did not change between them. Told twice,
    a reader would reasonably wonder what was different about the second time.

    Deduplicated against the document rather than by remembering here, because
    the document is what actually gets emitted: a cache on this function would
    have to be per run, and the run already has one thing that is per run and
    holds diagnostics.
    """
    credential = admin_resolve(
        target,
        env=os.environ,
        prompt=run.prompt,
        read_ref=_admin_reader(target, run, config),
    )
    already = {(one.code, one.target) for one in run.document.diagnostics if one.code is not None}
    run.document.diagnostics.extend(
        one
        for one in admin_diagnostics(target.name, credential)
        if (one.code, one.target) not in already
    )
    return credential


def _admin_notices(run: Invocation) -> list[str]:
    """The low-assurance flag, for somebody reading a terminal.

    Read back off the document rather than collected alongside it, which is
    `_doctor_exit`'s rule about "missing" applied to this: the text and the JSON
    have to say the same thing, and two code paths working out what to say
    separately is how they stop doing so.

    **`doctor` prints it and the other verbs do not**, though all of them emit
    the diagnostic. P2 asks for the source to be flagged *in output* and text is
    the default output, so something has to print it -- but the thing being
    reported is a property of the *configuration*, identical on every run until
    somebody edits the file. Printed by `creds apply`, it would be a line under
    every rotation forever, which is the warning-a-reader-learns-to-filter
    failure that :data:`~sopuli.diagnostics.PASSWORD_REUSE_ENFORCED` and
    :func:`~sopuli.diagnostics.admin_diagnostics` are both written to avoid.

    That is the distinction the other printed notices already draw, rather than a
    new one. :data:`~sopuli.diagnostics.REPAIR_DOCUMENT_STALE` is printed because
    "the document *you* just passed is thirteen days old" is about this
    invocation, and :data:`~sopuli.diagnostics.GUARDRAIL_UNCHECKED` because a
    check that did not run is about this run's accounts. "Your file authenticates
    from a variable" is about neither, and `doctor` is the verb whose whole job
    is to report on the setup -- so it is where a person goes to be told, and
    ``diagnostics[]`` is where anything alerting reads it from on every command.
    """
    return [one.message for one in run.document.diagnostics if one.code == LOW_ASSURANCE_ADMIN]


def _open_session(
    target: ExpandedTarget, run: Invocation, config: Config, *, scope_only: bool = False
) -> Session:
    """One connection to one target, with the admin credential P2 resolves.

    Extracted because two passes need it: the pre-flight that refuses a strategy
    the estate cannot honour, and the run that applies. Identical in both, which
    is the point -- a pre-flight that connected differently would be clearing a
    different thing from the one that runs.

    ``scope_only`` is `doctor`'s, which only asks what the target is. Every
    other command is checked against the driver's
    :attr:`~sopuli.driver.registry.DatabaseDriver.commands`, by the command
    this run is (:func:`~sopuli.driver.registry.require_command`).

    A session that can name its cluster (PostgreSQL) or server (MySQL and
    MariaDB, and on a Galera node also its cluster) reads its scope here, and
    is closed and refused if another target of this run already reached any of
    them (:func:`sopuli.driver.clusters.claim`). The scope comes
    first, so a superuser is refused before anything else is asked. A session
    that claims less than it could raises `SOPULI-W068` (:func:`_claim`).
    `doctor` does all of this itself, so that a refusal is reported for a
    target it reached.
    """
    if not scope_only:
        require_command(target.target, run.document.command)
    driver = driver_for(target.target, _driver_context(run, config))
    credential = _admin_credential(target, run, config)
    session = driver.connect(target, credential.credential)
    if scope_only:
        return session
    try:
        if isinstance(session, ClusterIdentity):
            _claim(session, target.name, run, in_text=True)
    except BaseException:
        with suppress(Exception):
            session.close()
        raise
    return session


def _claim(
    session: Session, target: str, run: Invocation, *, in_text: bool
) -> tuple[Scope, tuple[str, ...]]:
    """:func:`~sopuli.driver.clusters.scope_and_claim` for this run, and
    `SOPULI-W068` where the session claimed less than it could (#1363).

    Once per target: a run opens a target more than once, for its pre-flight
    and for the run itself. The first warning is kept. A node's state can change
    between the two opens, but the first message is true of the open it came
    from, and either way the check was skipped in this run. `doctor` passes
    ``in_text=False``: its text view prints the caveat as a note on the target,
    and the warning goes in ``diagnostics[]`` alone.
    """
    scope, caveats = scope_and_claim(session, target, run.clusters)
    for caveat in caveats:
        warning = identity_unchecked(target, caveat)
        if any(
            one.code == warning.code and one.target == target for one in run.document.diagnostics
        ):
            continue
        if in_text:
            run.document.warn_in_text(warning)
        else:
            run.document.diagnostics.append(warning)
    return scope, caveats


def _driver_context(run: Invocation, config: Config) -> DriverContext:
    """What every driver this run builds is built from (P1's run half)."""
    return DriverContext(
        env=os.environ,
        correlation_id=run.document.correlation_id,
        timeouts=_timeouts(run),
        runtime=config.runtime,
    )


def _plan_scope(
    expanded: ExpandedTarget,
    run: Invocation,
    config: Config,
    scopes: dict[str, Scope | None],
) -> Scope | None:
    """One target's scope for a plan-time check, read over one connection and
    kept in ``scopes``, so the checks a run makes share one login per target.

    ``None`` where the target could not be reached or its scope not read: the
    run reports that on its rows, and each check makes its own second check
    when it sends. A connection the driver refuses as a missing capability,
    such as SQL Server's reset under ``encrypt: strict``, refuses the run
    here instead, exit 5 (invariant 4, #1551).
    """
    if expanded.name in scopes:
        return scopes[expanded.name]
    found: Scope | None = None
    try:
        session = _open_session(expanded, run, config)
    except UnsupportedCapabilityError:
        raise
    except Exception:  # noqa: BLE001 -- the run reports it on each row
        scopes[expanded.name] = None
        return None
    try:
        found = session.scope()
    except Exception:  # noqa: BLE001 -- likewise
        found = None
    finally:
        with suppress(Exception):
            session.close()
    scopes[expanded.name] = found
    return found


def _require_encryption(
    targets: Iterable[ExpandedTarget],
    run: Invocation,
    config: Config,
    *,
    scopes: dict[str, Scope | None] | None = None,
) -> None:
    """Refuse, at plan time, to send a password over an unencrypted connection
    (#857).

    Invariant 4: where `safety.require_encryption` asks for an encrypted
    connection and a target has none, the run stops before any password is drawn
    or any database is changed, with exit 5 naming the target and the key that
    required it. `unknown` counts as not encrypted, because a connection whose
    encryption could not be read may be in clear.

    **One connection per target that requires it, and none otherwise**, so a
    config that does not turn the setting on costs nothing. A target this cannot
    reach, or whose scope it cannot read, is left to the run, which reports it on
    its rows. That is not a way past the check: the run reads the connection it
    sends over again, and :func:`_unencrypted` refuses that row there.

    **A PostgreSQL target under `sslmode: disable`, a MySQL or MariaDB target
    under `ssl_mode: DISABLED`, or a SQL Server target under `encrypt:
    optional`, is refused before any connection** (#1058, #1221, #1549), in
    a first pass over every target. That mode never negotiates TLS, so the
    config already answers what a connection would, and the run does not wait
    on another target's connection to say so. libpq's `allow` and `prefer`, and
    MySQL's `PREFERRED`, may still negotiate it, so they are read like any other.
    """
    required = [
        (expanded, location)
        for expanded in targets
        if (location := encryption_required_at(expanded, config, run.resolved)) is not None
    ]
    for expanded, location in required:
        tls = tls_setting(expanded)
        if tls is not None and tls.never_encrypts:
            raise UnsupportedCapabilityError(
                ENCRYPTED_CONNECTION,
                target=expanded.name,
                hint=(
                    f"`{location}` requires it, and `{tls.at}` is `{tls.mode}`, which never "
                    f"encrypts: use `{tls.key}: {tls.default}`"
                ),
            )
    cache: dict[str, Scope | None] = {} if scopes is None else scopes
    for expanded, location in required:
        scope = _plan_scope(expanded, run, config, cache)
        if scope is None:
            continue
        refusal = _unencrypted(scope.encryption, target=expanded.name, location=location)
        if refusal is not None:
            raise refusal


#: The products whose driver reports whether the server takes the password
#: value it computes (:data:`~sopuli.driver.protocol.PASSWORD_VALUE`): MariaDB
#: where no validation plugin refuses it (#1310), and MySQL where the tool
#: hashes with the server's rounds (#1861).
PASSWORD_VALUE_TYPES = frozenset({MARIADB, MYSQL})

#: The products whose session asks the server, before a change, which version
#: of the password value it takes (``hash_version``, #1564).
VALUE_CHECK_TYPES = frozenset({MSSQL})


def _refused_at_connect(expanded: ExpandedTarget) -> bool:
    """Whether the driver can refuse this target's connection as a missing
    capability: SQL Server under ``encrypt: strict`` (#1549)."""
    target = expanded.target
    return target.type == MSSQL and target.mssql_settings.encrypt == MSSQL_STRICT


def _require_connection(
    targets: Iterable[ExpandedTarget],
    run: Invocation,
    config: Config,
    *,
    scopes: dict[str, Scope | None],
) -> None:
    """Refuse, at plan time, a target whose connection the driver refuses as
    a missing capability (#1551).

    Invariant 4: a SQL Server target whose connection under ``encrypt:
    strict`` the server resets is refused as lacking ``strict_encryption``,
    exit 5, naming the target, before any password is drawn or any target
    changed. :func:`_plan_scope` raises it. One login per such target, shared
    through ``scopes`` with the checks before it, and none for any other
    target. A target this cannot reach is left to the run.
    """
    for expanded in targets:
        if _refused_at_connect(expanded):
            _plan_scope(expanded, run, config, scopes)


@runtime_checkable
class _ValueChecked(Protocol):
    """A session that asks the server which password value it takes."""

    def hash_version(self) -> int: ...


#: What each SQL Server value version is, for the plan's note.
_VALUE_VERSIONS = {0x0300: "PBKDF2-HMAC-SHA512", 0x0200: "SHA-512"}


def _value_versions(
    targets: Iterable[ExpandedTarget], run: Invocation, config: Config
) -> list[Diagnostic]:
    """`--dry-run`: the password value each SQL Server target would be sent,
    as an ``info`` diagnostic per target (#1564).

    The caller passes the targets with something to send. Each gets one
    login and the rolled-back value check. A target whose answer is neither
    ``ok`` nor ``15021``, one this cannot reach, or one whose check fails
    another way, such as for a missing grant, gets a note that says so, with
    the error: the run would refuse that target and go on to the others
    (#1551). A capability refused at connect, such as ``strict_encryption``,
    still refuses the whole run, as it does at plan time.
    """
    named: list[Diagnostic] = []
    for expanded in targets:
        if expanded.target.type not in VALUE_CHECK_TYPES:
            continue
        try:
            session = _open_session(expanded, run, config)
        except UnsupportedCapabilityError:
            raise
        except Exception as error:  # noqa: BLE001 -- a note, as the run's row would be
            named.append(_unanswered(expanded.name, error))
            continue
        try:
            if not isinstance(session, _ValueChecked):
                continue
            version = session.hash_version()
        except Exception as error:  # noqa: BLE001 -- likewise, a refused value included
            named.append(_unanswered(expanded.name, error))
            continue
        finally:
            with suppress(Exception):
                session.close()
        named.append(
            Diagnostic(
                level="info",
                target=expanded.name,
                message=(
                    f'target "{expanded.name}" takes a 0x{version:04X} password value '
                    f"({_VALUE_VERSIONS[version]}), which a change sends"
                ),
            )
        )
    return named


def _unanswered(target: str, error: Exception) -> Diagnostic:
    """The dry run's note for a target whose value check gave no answer."""
    return Diagnostic(
        level="info",
        target=target,
        message=(
            f'target "{target}" did not say which password value it takes, and a change '
            f"would stop there: {_finding(error).message}"
        ),
    )


#: The products whose rollover close sends a password value, so it changes the
#: account's login, and `finish-rollover` runs UC-1 §4's checks first, as `creds
#: apply` does (#1344). Oracle's and MySQL's close sets no password.
CLOSE_SETS_PASSWORD_TYPES = frozenset({MARIADB})


def _require_password_value(
    targets: Iterable[ExpandedTarget],
    run: Invocation,
    config: Config,
    *,
    scopes: dict[str, Scope | None],
    types: frozenset[str] | None = None,
) -> None:
    """Refuse, at plan time, a target that would refuse every password value
    the driver sends, or one the driver does not compute: a MariaDB target
    whose password validation plugin refuses it (#1310), and a MySQL target
    whose ``caching_sha2_password_digest_rounds`` the tool does not hash with
    (#1861).

    Invariant 4: while a plugin such as ``simple_password_check`` is active and
    ``strict_password_validation`` is on, MariaDB answers every change with
    a plain ``1396`` (``12_password_check_probe.py``). On MySQL the driver
    would refuse the target only when it builds the hash, after earlier
    targets may have changed. Exit 5, naming ``password_value``, the target
    and the setting, before any password is drawn; the driver's own refusal,
    when it sends, names the plugins or the rounds. One connection per target
    of ``types``, :data:`PASSWORD_VALUE_TYPES` unless given, shared through
    ``scopes``, and none for another product. A
    target whose scope this cannot read is left to the run, and the driver
    asks again before it sends.
    """
    checked = PASSWORD_VALUE_TYPES if types is None else types
    for expanded in targets:
        if expanded.target.type not in checked:
            continue
        scope = _plan_scope(expanded, run, config, scopes)
        if scope is not None:
            hint = MYSQL_VALUE_HINT if expanded.target.type == MYSQL else password_value_hint()
            require_capability(scope, PASSWORD_VALUE, target=expanded.name, hint=hint)


def _require_seen_expiry(
    targets: Iterable[ExpandedTarget],
    run: Invocation,
    config: Config,
    *,
    delivery: Delivery,
    scopes: dict[str, Scope | None],
) -> None:
    """Refuse a seen reset, at plan time, on a target that cannot set a
    password that must be changed at the next login (#1201; #1554, Q8).

    The seen path's expiry is what ends the DBA's exposure (UC-2 §1), so a
    target without ``expire_on_reset`` cannot take it: PostgreSQL has no
    "change the password at next login". SQL Server has it without
    ``expire_password``, because ``MUST_CHANGE`` comes only with a new
    password. Exit 5, naming the target, before any password
    is drawn. One connection per target on the seen path, shared through
    ``scopes`` with :func:`_require_encryption`, and none on an unseen one. A
    target whose scope this cannot read is left to the run, which asks again in
    :func:`_reset_one` before it draws a password.
    """
    if not delivery.is_seen:
        return
    for expanded in targets:
        scope = _plan_scope(expanded, run, config, scopes)
        if scope is not None:
            reset.require_seen_expiry(scope, target=expanded.name)


def _unencrypted(
    encryption: Encryption, *, target: str, location: str
) -> UnsupportedCapabilityError | None:
    """The refusal for a password about to cross this connection, or ``None``
    where it is encrypted. ``location`` is the key that required it."""
    if encryption.method in ENCRYPTED:
        return None
    return UnsupportedCapabilityError(
        ENCRYPTED_CONNECTION,
        target=target,
        hint=(
            f"`{location}` requires it, and this connection's encryption is "
            f"{encryption.method}: {encryption.hint or 'nothing more is known'}"
        ),
    )


#: What to do about an attribute a target does not report the capability for.
_ATTRIBUTE_HINTS = {
    ACCOUNT_LOCK_STATE: (
        "this target cannot lock or unlock an account: bind its accounts to a "
        "policy without that key"
    ),
    PROFILE_MANAGEMENT: (
        "the tool account cannot read this target's password profiles. Where the "
        "product has them, grant what reads them, as its privileges document lists; "
        "where it has none, bind its accounts to a policy without that key"
    ),
}


def _needs_of(attributes: AccountAttributes, at: str) -> dict[str, str]:
    """The capabilities one account's attributes need, each with the key under
    ``at`` that asks for it."""
    needed: dict[str, str] = {}
    if attributes.unlock:
        needed[ACCOUNT_LOCK_STATE] = f"{at}.unlock_if_locked"
    if attributes.profile is not None:
        needed[PROFILE_MANAGEMENT] = f"{at}.profile"
    return needed


def _attribute_needs(config: Config, bindings: Sequence[Binding]) -> dict[str, str]:
    """The capabilities these bindings' attributes need, each with the first
    policy key that asks for it."""
    needed: dict[str, str] = {}
    for binding in bindings:
        at = f"policies.{apply_states.policy_name_for(config, binding)}.account"
        for capability, key in _needs_of(apply_states.attributes_for(config, binding), at).items():
            needed.setdefault(capability, key)
    return needed


def _attribute_refusal(
    scope: Scope, needed: Mapping[str, str], *, target: str
) -> UnsupportedCapabilityError | None:
    """The refusal for the first needed capability ``scope`` lacks, or ``None``."""
    for capability, key in needed.items():
        if not scope.supports(capability):
            return UnsupportedCapabilityError(
                capability,
                target=target,
                hint=f"`{key}` asks for it, and {_ATTRIBUTE_HINTS[capability]}",
            )
    return None


def _require_attribute_capabilities(
    bindings: Sequence[Binding],
    run: Invocation,
    config: Config,
    *,
    scopes: dict[str, Scope | None] | None = None,
) -> None:
    """Refuse, at plan time, an account attribute a target cannot enforce
    (invariant 4, #1072).

    A policy's ``account.unlock_if_locked`` needs ``account_lock_state``, and
    its ``account.profile`` needs ``profile_management``. A target that lacks a
    capability a binding asks for is refused before any password is drawn or
    any database is changed, with exit 5 naming the capability, the target and
    the key. The question is the capability's, never the product's.

    **One connection per target that some binding asks an attribute of, and
    none otherwise**, shared with :func:`_require_encryption` through
    ``scopes``. A dry run reads it too, so the preview refuses what the run
    would. A target this cannot reach, or whose scope it cannot read, is left
    to the run, and :func:`_apply_one` asks again before it enforces anything.
    """
    by_target = {expanded.name: expanded for expanded in config.expanded_targets}
    cache: dict[str, Scope | None] = {} if scopes is None else scopes
    for target_name, grouped in _grouped(bindings).items():
        needed = _attribute_needs(config, grouped)
        if not needed:
            continue
        scope = _plan_scope(by_target[target_name], run, config, cache)
        if scope is None:
            continue
        refusal = _attribute_refusal(scope, needed, target=target_name)
        if refusal is not None:
            raise refusal


def _rolling_back(sources: Sequence[tuple[Binding, Source | None]]) -> frozenset[tuple[str, str]]:
    """The (target, account) pairs this run would apply from ``previous``.

    The pre-flight is not told the stage otherwise, and a rollback is the one
    case whose reuse history it has a reason to read.
    """
    return frozenset(
        (binding.target, binding.account)
        for binding, source in sources
        if source is not None and source.stage == PREVIOUS
    )


def _surveyable(sources: Sequence[tuple[Binding, Source | None]]) -> list[Binding]:
    """The accounts `apply` asks a pre-flight about: the ones it has work for.

    An account whose vault stage is empty is one this run will not touch, so
    surveying the target on its behalf spends a connection to learn something
    about work that is not going to happen. `rotate` passes its own list instead
    -- see :func:`_preflight` for why the two differ.
    """
    return [binding for binding, source in sources if source is not None]


def _preflight(
    surveyed: Sequence[Binding],
    run: Invocation,
    config: Config,
    *,
    strategy: str | None,
    full: bool,
    rollbacks: Collection[tuple[str, str]] = (),
    reuse: list[tuple[str, UserState]] | None = None,
    states: dict[tuple[str, str], UserState] | None = None,
    scopes: dict[str, Scope] | None = None,
    rotating: bool = False,
    rollover_caveats: list[Diagnostic] | None = None,
    ending: set[str] | None = None,
) -> list[Finding]:
    """UC-1 §8 step 3: ask the estate before anything is written.

    ``ending`` collects the targets whose session says a change ends a
    lockout (``change_ends_lockout``, SQL Server not on Linux, #1551), so a
    dry run can warn `SOPULI-W077` before the change.

    ``rollover_caveats`` collects `SOPULI-W064` for each account a rollover is
    allowed on with a caveat (#1271). `creds rotate --dry-run` warns of the
    ones it would stage; a run warns from the change itself.

    ``rotating`` is set by `creds rotate`, the one command that may open a
    window the tool must open itself (:func:`_refuse_tool_window`).

    One connection per target, and it does both jobs on the one connection: the
    strategy refusal, and -- under ``--preflight`` -- the rest of §8's list. The two
    are one pass because they want the same thing at the same moment, and a second
    pass would double a cost that is already the interesting part of this function.

    **It costs nothing unless it was asked for.** With no ``--strategy`` and no
    ``--preflight`` there is nothing to survey and this returns immediately: the
    regime is then chosen per account from what that account can actually do, and
    an ordinary repair of one target should not pay for a survey of twenty.

    That trade is the whole design of both flags. An operator who names a regime,
    or asks for a pre-flight, is asking for a property of the *estate* -- "no
    application will see a failed login tonight", "this will not stop half way"
    -- and a run that honoured it on four PDBs and discovered on the fifth that
    it could not would already have broken the promise.

    **An unhonourable strategy raises where it is found**, before the survey has
    visited the rest of the estate, and that is deliberate. Invariant 4's
    capability refusal carries its own exit code and names the capability and the
    target; it is not a finding to be collected among others, and an operator who
    named a regime this estate cannot honour has one thing to fix before anything
    else is worth reporting.

    **An unreachable target is a finding only under ``--preflight``.** Without it,
    the run reports one per account with the vendor code and carries on, and turning
    that into a plan-time refusal here would make an unreachable database look like
    a strategy problem. With the flag, being unable to reach a target is exactly
    what was asked about.

    **The caller decides which accounts are surveyed**, and the two callers
    decide differently for a reason worth stating. `apply` passes the accounts
    that have something to apply -- an empty vault stage means the run will not
    touch that account, so surveying its target buys nothing. `rotate` passes
    everything it is about to rotate, because it has not staged yet: at step 3
    there is no `pending` anywhere, and a first-ever rotation has no `current`
    either, so filtering on what the vault already holds would skip the whole
    estate on exactly the run whose pre-flight matters most.

    **A rollback on a reuse-restricted profile is reported, not found.**
    ``rollbacks`` names the (target, account) pairs the caller would apply from
    ``previous``, and each one whose profile restricts reuse is appended to
    ``reuse`` -- read off the ``describe_user`` this survey already makes, so it
    costs no extra round trip. It goes out rather than into the findings because it
    is ``SOPULI-W028``, a warning with a code of its own, and decision #568 is to
    report it rather than refuse: a finding would be the second spelling of one
    warning, and a blocking one would be the refusal that was not chosen.

    **Each account read is kept in ``states``**, by (target, account), where the
    caller passes one. `apply --dry-run` asks the guardrail pass's question of
    them (#988), so the forecast costs no connection the survey did not open.
    Each target's scope is kept in ``scopes`` the same way, for the
    capabilities the run asks before its review (#1116).
    """
    if strategy is None and not full:
        return []

    by_target = {expanded.name: expanded for expanded in config.expanded_targets}
    grouped: dict[str, list[Binding]] = {}
    for binding in surveyed:
        grouped.setdefault(binding.target, []).append(binding)

    findings: list[Finding] = []
    for name, bindings in grouped.items():
        try:
            session = _open_session(by_target[name], run, config)
        except Exception as error:  # noqa: BLE001 -- the run reports this per account
            if full:
                reported = _finding(error)
                findings.append(
                    preflight.unreachable(name, message=reported.message, hint=reported.hint)
                )
            continue
        try:
            if strategy is not None:
                _check_strategy(
                    session,
                    bindings,
                    strategy=strategy,
                    target=name,
                    config=config,
                    rotating=rotating,
                    caveats=rollover_caveats,
                )
            if full:
                if ending is not None:
                    try:
                        if getattr(session, "change_ends_lockout", False):
                            ending.add(name)
                    except Exception as error:  # noqa: BLE001 -- a finding, not a crash
                        # Blocking: a preview that forecast nothing here could
                        # say the opposite of what the run then does.
                        findings.append(
                            Finding(
                                target=name,
                                check=preflight.SCOPE,
                                message=(
                                    "could not read whether a change ends a lockout here: "
                                    f"{_finding(error).message}"
                                ),
                                hint="the connection worked; this is what it could not read",
                            )
                        )
                findings.extend(
                    _preflight_target(
                        session,
                        by_target[name],
                        bindings,
                        config,
                        rollbacks=rollbacks,
                        reuse=reuse,
                        states=states,
                        scopes=scopes,
                        rotating=rotating,
                    )
                )
        finally:
            with suppress(Exception):
                session.close()
    return findings


def _account_finding(
    target: str, account: str, error: Exception, *, unread: str | None = None
) -> Finding:
    """A blocking pre-flight finding about one account, from ``error``.

    ``unread`` names what could not be read, where the error is a read that
    failed rather than an answer about the account, so the message says so.
    """
    reported = _finding(error)
    message = reported.message
    if unread is not None:
        message = f"could not read {unread}: {message}"
    return Finding(
        target=target,
        check=preflight.ACCOUNT,
        message=message,
        hint=reported.hint,
        account=account,
        category=reported.category,
    )


def _preflight_target(
    session: Any,
    target: ExpandedTarget,
    bindings: Sequence[Binding],
    config: Config,
    *,
    rollbacks: Collection[tuple[str, str]] = (),
    reuse: list[tuple[str, UserState]] | None = None,
    states: dict[tuple[str, str], UserState] | None = None,
    scopes: dict[str, Scope] | None = None,
    rotating: bool = False,
) -> tuple[Finding, ...]:
    """One reachable target, against §8's remaining checks.

    ``rotating`` is set by `creds rotate`, whose pre-flight also asks the
    session whether each login can take a password before one is staged
    (``require_changeable``, SQL Server's pending ``MUST_CHANGE``, #1551).

    Reading is here and deciding is in :mod:`sopuli.preflight`, which is the
    arrangement every other verb in this file has with its own decision module.

    **Every probe that fails is a finding rather than an exception**, and each is
    reported as the check it was answering rather than as unreachability --
    `doctor` draws the same line and for the same reason: a dictionary view this
    account cannot read would otherwise send somebody to the listener over a
    grant. The probes are separate for that reason too, since a service account
    can be perfectly able to describe its scope, unable to audit its own
    privileges, and unable to read the roles an account holds -- three grants,
    three answers.

    Letting any of them escape would abort the survey and take every finding
    gathered so far with it, which is precisely what a run asking "tell me
    everything before you start" did not ask for.
    """
    try:
        scope = session.scope()
    except Exception as error:  # noqa: BLE001 -- a finding, not a crash
        return (
            Finding(
                target=target.name,
                check=preflight.SCOPE,
                message=_finding(error).message,
                hint="the connection worked; this is what it could not read",
            ),
        )
    if scopes is not None:
        scopes[target.name] = scope

    missing_accounts: list[str] = []
    missing_profiles: list[tuple[str, str]] = []
    unreadable: list[Finding] = []
    # Accounts the guardrails refuse whatever is granted (#1117), upper-cased.
    # The pre-flight asks nothing further about them: not their grants in the
    # audit below, and not their profile. The guardrails skip each one in the
    # run itself.
    reserved: set[str] = set()
    for binding in bindings:
        try:
            state = session.describe_user(binding.account)
        except Exception as error:  # noqa: BLE001 -- a finding about this account
            # `describe_user` raises where the account's *state* cannot be read
            # rather than where the account is absent -- `RolesUnreadableError`
            # is the one that exists, for a `DBA_ROLE_PRIVS` this service
            # account is not granted. Letting it escape would abort the survey
            # and take every finding gathered so far with it, which is the
            # opposite of what a run asking "tell me everything first" wants.
            #
            # Blocking, unlike the privilege audit below, and the asymmetry is
            # the point: that one establishes nothing either way, while this one
            # is the input guardrail 4 refuses on, and treating an unreadable
            # answer as "holds no admin role" is the silent success
            # `RolesUnreadableError` was raised to prevent.
            unreadable.append(_account_finding(target.name, binding.account, error))
            continue
        if states is not None and state is not None:
            states[(target.name, binding.account)] = state
        if state is None:
            missing_accounts.append(binding.account)
            continue
        if guardrails.server_reserved(state):
            # Its profile move and reuse limits are for a change that will not
            # happen, so a profile that is not there must not refuse the run.
            reserved.add(binding.account.upper())
            continue
        changeable = getattr(session, "require_changeable", None)
        if rotating and changeable is not None:
            # SQL Server (#1551): a login that can take no password, such as
            # one whose `MUST_CHANGE` is pending, blocks `creds rotate` here,
            # before it stages one for it. `apply` reports such a login as
            # one row and goes on, so its pre-flight does not ask. A read that
            # failed is a blocking finding too, as `describe_user`'s is above,
            # and says that it is a read that failed, so the survey goes on to
            # the other logins and targets.
            try:
                changeable(binding.account)
            except Exception as error:  # noqa: BLE001 -- a finding, not a crash
                about = isinstance(error, DriverError) and error.about_account
                unreadable.append(
                    _account_finding(
                        target.name,
                        binding.account,
                        error,
                        unread=None if about else "whether it can take a password",
                    )
                )
                continue

        # §5's profile assignment, asked before anything is written (decision #301).
        # Only where the policy declares one and the account is not already on it:
        # the question is whether this run's *move* can land, and an account already
        # there is not moving.
        moving = strategies.moves_profile(state, apply_states.attributes_for(config, binding))

        # The reuse read, only where the account stays on the profile read here: a
        # move lands before the password does, so these limits are not the ones the
        # statement meets, and the destination's are not read. The run's own W028,
        # taken from the account as re-read after the move, still covers it.
        if (
            reuse is not None
            and moving is None
            and (target.name, binding.account) in rollbacks
            and reuse_restricted(state.password_reuse_max, state.password_reuse_time)
        ):
            reuse.append((target.name, state))

        if moving is None:
            continue
        try:
            found = session.resolve_profile(moving)
        except UnsupportedCapabilityError:
            # Invariant 4, and the one exception this survey lets past: the
            # target cannot read profiles at all, so the assignment this run
            # intends can never run here. That is a plan-time refusal with its
            # own exit code naming the capability, not a finding among others --
            # the same escape `_check_strategy` gives it.
            raise
        except Exception as error:  # noqa: BLE001 -- a finding about this account
            # Reported and **not** blocking, on the rule this function states and
            # the privilege audit below also follows: a dictionary read that
            # failed has established nothing either way, and refusing over it
            # would mean an estate that will not grant `DBA_PROFILES` can never
            # run a pre-flight. The run still cannot move an account onto a
            # profile that is not there -- the driver asks the same question
            # again before its own statement and refuses that account -- so what
            # is lost is the early warning, which is exactly what the finding
            # says.
            reported = _finding(error)
            unreadable.append(
                Finding(
                    target=target.name,
                    check=preflight.PROFILE,
                    message=(
                        f"could not establish whether profile {moving!r} exists here: "
                        f"{reported.message}"
                    ),
                    hint="nothing about this account's profile was established, either way",
                    account=binding.account,
                    category=reported.category,
                    blocking=False,
                    code=PROFILE_UNREAD,
                )
            )
            continue
        if found is None:
            missing_profiles.append((binding.account, moving))

    try:
        # The accounts this run surveys, not every one declared: a grant missing
        # for an account the selectors left out does not block this run. Nor for
        # one the guardrails refuse whatever is granted: no grant could change
        # it, and asking for one refused the whole run over an account the
        # guardrails skip (#1117). The pre-flight reads only `missing` and the
        # hint from the audit, so leaving the account out loses nothing here;
        # `doctor --check-privileges` still audits every declared account.
        surveyed = tuple(
            account
            for account in _declared_on(bindings, target.name)
            if account.upper() not in reserved
        )
        audit = session.privileges(accounts=surveyed)
        missing_privileges = tuple(audit.missing)
        privileges_hint = audit.hint
    except Exception as error:  # noqa: BLE001 -- likewise
        # Reported and **not** blocking. The audit establishes nothing either
        # way when it cannot be read, and refusing over it would mean an estate
        # that will not grant the view can never run a pre-flight -- while
        # staying silent would be the guard that is not running and does not say
        # so, which UC-1 §7 rules out for `check`'s LCOUNT guard by name.
        missing_privileges = ()
        privileges_hint = None
        privilege_finding: tuple[Finding, ...] = (
            Finding(
                target=target.name,
                check=preflight.PRIVILEGES,
                message=f"the privilege audit could not be read: {_finding(error).message}",
                hint="nothing about this target's grants was established, either way",
                category="authorization",
                blocking=False,
                code=PRIVILEGE_AUDIT_UNREAD,
            ),
        )
    else:
        privilege_finding = ()

    declared = target.target.oracle
    return (
        preflight.survey(
            target.name,
            scope=scope,
            declared_scope=declared.scope,
            declared_container=declared.container,
            missing_accounts=missing_accounts,
            missing_profiles=missing_profiles,
            missing_privileges=missing_privileges,
            privileges_hint=privileges_hint,
        )
        + tuple(unreadable)
        + privilege_finding
    )


def _preflight_diagnostics(findings: Sequence[Finding]) -> list[Diagnostic]:
    """Every finding as a run-level diagnostic, blocking or not.

    Emitted whether or not the run goes ahead, which is the half worth stating: a
    survey that found only caveats lets the run proceed, and those caveats are
    exactly what a document read afterwards needs in order to know how much the
    pre-flight actually established.

    ``level`` carries the distinction -- ``error`` for a finding that refused the
    run, ``warning`` for one that could not establish anything. A warning carries
    its finding's code, one per check that can warn (J3, decided on #798). An
    error carries none: the run-level `error.category` already says which kind of
    problem stopped it -- ``connectivity``, ``authorization`` or ``database`` --
    which is the branch a consumer needs.
    """
    return [
        Diagnostic(
            level="error" if one.blocking else "warning",
            message=f"{one.check}: {one.message}",
            target=one.target,
            account=one.account,
            code=one.code,
        )
        for one in findings
    ]


def _refuse_preflight(
    findings: Sequence[Finding], document: Any, *, header: str, notes: Sequence[str] = ()
) -> str:
    """Report the refusal, and change nothing.

    Exit 1, which is what "nothing changed anywhere" already means for this verb
    (UC-1 §5). Not exit 9: the estate disagreeing with the file is not the same
    as a file that could not be read, and `config validate` would pass on every
    one of these. Not exit 5 either -- that is invariant 4's capability code, and
    the capability refusal never reaches here because it raises.

    ``notes`` carries the run-level notices the ordinary return paths render, so a
    refusal does not silently drop them. Otherwise a stale ``--repair`` document
    under ``--preflight`` would be serialised into ``diagnostics[]`` and printed
    nowhere. `03-json-output.md` §3 says `SOPULI-W020` is printed as well as
    serialised, because the person who typed the flag is who it is for -- and a
    refusal is a worse place to lose a warning than a success, because it is where
    somebody is already reading.
    """
    first = preflight.refusal(findings)
    if first is None:  # pragma: no cover - the caller asks before calling
        raise ValueError("nothing in this pre-flight refuses the run")
    document.error = Error(
        category=first.category,
        message=preflight.summarise(findings),
        hint=first.hint,
    )
    blocking = sum(1 for one in findings if one.blocking)
    document.finish(ExitCode.FAILURE, Summary(total=len(findings), failed=blocking))
    return "\n".join([f"{header}\n\n{render_preflight(findings)}", *render_notices(notes)])


def _refuse_tool_window(strategy: str, user: UserState, *, target: str, rotating: bool) -> None:
    """Refuse `creds apply --strategy rollover` where the tool would have to
    open the window itself, on MySQL (#1224).

    `apply` sets a staged ``pending`` without changing what is retained,
    because it cannot tell a first set from a re-set
    (:func:`sopuli.strategy.old_password`). Reporting ``rollover`` there would
    say the old password still works when it may not.
    """
    if rotating or not strategies.tool_opens_window(strategy, user):
        return
    raise DriverError(
        f"--strategy rollover cannot be honoured for {user.name!r} in {target!r}: "
        "no profile opens a window here, and `creds apply` does not open one",
        hint=(
            "`sopuli creds rotate --strategy rollover` opens the window when it sets "
            "the new password. To finish such a rotation, run `creds apply` without "
            "--strategy: it sets the rotation's staged password again and leaves the "
            "window open"
        ),
    )


def _check_strategy(
    session: Any,
    bindings: Sequence[Binding],
    *,
    strategy: str,
    target: str,
    config: Config,
    rotating: bool = False,
    caveats: list[Diagnostic] | None = None,
) -> None:
    """Every account in one target, against one requested regime.

    ``caveats`` collects the driver's caveat about a rollover it allows, as
    `SOPULI-W064` (#1271).

    Rollover goes through the driver's own ``require_rollover``, which owns both of
    its refusals and carries the exact ``ALTER PROFILE`` for the second. The other
    two are :mod:`sopuli.strategy`'s, because they are about the regime the operator
    asked for rather than about anything the driver knows.

    An account the database does not have is skipped, for **every** regime:
    ``ACCOUNT_MISSING`` is a state the run reports per account, and refusing the
    whole estate over one would turn a per-account finding into a plan-time
    failure. The check is here rather than inside each branch because
    ``require_rollover`` raises for a missing account too -- it has no way to
    know this caller would rather skip it -- so a rollover pre-flight that asked
    it first would refuse an estate over an account the run was going to report
    on anyway.

    That means the rollover branch reads the account twice, once here and once
    inside ``require_rollover``. Deliberate: the driver owns that refusal and reads
    what it needs for it, and one extra query on a pre-flight that only runs under
    an explicit ``--strategy`` is a cheaper thing to spend than a second copy of the
    refusal.

    **A target with no rollover at all is refused before any account is read**
    (#1072), so the refusal cannot depend on a declared account existing. The
    driver's own ``require_rollover`` makes it, with its hint: it asks the
    capability before the account.
    """
    if (
        strategy == strategies.ROLLOVER
        and bindings
        and not session.scope().supports(PASSWORD_ROLLOVER)
    ):
        session.require_rollover(bindings[0].account)
        # Reached only by a driver that broke the protocol's order.
        raise UnsupportedCapabilityError(
            PASSWORD_ROLLOVER,
            target=target,
            hint="this target has no password rollover: use --strategy staged",
        )
    for binding in bindings:
        user = session.describe_user(binding.account)
        if user is None:
            continue

        # The profile-assignment check (decision #301) comes first because it says
        # the question below cannot be answered rather than answering it. A profile
        # decides whether a rollover window opens, so judging a named regime against
        # the profile an account is about to *leave* would clear `--strategy staged`
        # on one profile and then run it under another that opens a window.
        moving = strategies.moving_profile(
            strategy,
            user,
            strategies.moves_profile(user, apply_states.attributes_for(config, binding)),
        )
        if moving is not None:
            raise DriverError(
                f"--strategy {strategy} cannot be honoured for {binding.account!r} "
                f"in {target!r}: {moving.message}",
                hint=moving.hint,
            )

        if strategy == strategies.ROLLOVER:
            caveat = session.require_rollover(binding.account)
            _refuse_tool_window(strategy, user, target=target, rotating=rotating)
            if caveat and caveats is not None:
                # Allowed, with what the window will not do here (#1271). The
                # caller decides whether to warn of it: `--dry-run` does.
                caveats.append(rollover_caveat(target, binding.account, caveat))
            continue
        refusal = strategies.unhonourable(strategy, session.scope(), user)
        if refusal is None:
            continue
        if refusal.capability is not None:
            raise UnsupportedCapabilityError(refusal.capability, target=target, hint=refusal.hint)
        raise DriverError(
            f"--strategy {strategy} cannot run for {binding.account!r} in {target!r}: "
            f"{refusal.message}",
            hint=refusal.hint,
        )


def _redraw_estate(
    applied: list[_Applied],
    documents: dict[LockKey, Any],
    stores: Mapping[str, SecretStore],
    run: Invocation,
    config: Config,
    *,
    estate: Config,
    manager: LockManager,
    margin: int,
    strategy: str | None,
    selection: Selection,
    force: bool,
    requested: str | None,
    diagnostics: list[Diagnostic],
) -> tuple[list[_Applied], LockStolenError | None]:
    """Draw again for the accounts whose password the server itself refused.

    UC-1 §6.4 (decision #268). ``ORA-28003`` and ``ORA-28007`` say the *value* was
    unacceptable, and neither can be known before the statement is issued -- a
    verify function is arbitrary PL/SQL that cannot be consulted (invariants 13 and
    14), and a reuse history is hashed. So this is the only place the answer can be
    found. Telling an operator to re-run `creds generate` and hope is the loop §6.4
    rules out.

    **The unit is an account, not a document and not the estate.** Passwords are
    drawn per account even where accounts share a document (§4), so a refusal
    implicates exactly the account that met it. What is re-applied is that
    account's own bindings -- every target it is bound to, including ones this
    run has already visited -- because they share one password and have to end
    the run holding the same one.

    **Re-applying is** :func:`_apply_estate` **again, on a narrowed source
    list**, rather than a second loop that would have to re-derive the lease
    renewal, the fence and the per-target connection, and could come to disagree
    with the first about any of them.

    **The restage happens under the lock this run already holds**, before the
    re-apply. A crash between the two leaves a ``pending`` that some target may
    hold, which is the state UC-1 §3 designed ``pending`` to be recoverable from;
    the opposite ordering leaves a password that exists nowhere.

    **Nothing here is quiet.** Every draw is a warning naming the account and the
    server's own message, and so is every refusal to draw: three of
    :func:`sopuli.apply.may_redraw`'s four answers are the tool declining to act,
    and a run that silently declined is the behaviour this replaces.
    """
    reported: set[tuple[str, LockKey]] = set()
    # Bounded by the budget, which is what ends this loop in practice: every
    # round raises each account's `redraws` by one, so after `DRAW_LIMIT` of them
    # `may_redraw` refuses everything and the return below fires. The `range` is
    # the structural backstop -- an unbounded loop that mutates databases and
    # writes secrets should not depend for its termination on arithmetic done
    # three functions away.
    for _ in range(apply_states.DRAW_LIMIT):
        wanted, declined = _wants_redraw(
            applied, documents, config, estate=estate, reported=reported
        )
        diagnostics.extend(declined)
        if not wanted:
            return applied, None

        try:
            restaged = _restage(
                wanted, documents, stores, config, estate=estate, manager=manager, run=run
            )
        except LockStolenError as taken:
            # Named apart from `stolen` below: `except ... as` unbinds its target
            # at the end of the block, so reusing the name would leave the
            # assignment further down writing to a variable Python had deleted.
            return applied, taken
        diagnostics.extend(restaged.diagnostics)

        again, stolen = _apply_estate(
            _sources(_every_target_of(restaged.accounts, applied), documents, stage=requested),
            run,
            config,
            manager=manager,
            margin=margin,
            strategy=strategy,
            selection=selection,
            force=force,
            requested=requested,
            # The first round changed some of these targets, and the restage has
            # written the new password over the one they hold. Skipping them now
            # would leave a password the vault no longer stores anywhere.
            ask_first=False,
            # The restage staged a new `pending`, which cleared the mark.
            spend_reach=_vault_marks(documents, stores, manager=manager, run=run),
        )
        applied = _splice(applied, again)
        if stolen is not None:
            return applied, stolen
    return applied, None


def _wants_redraw(
    applied: Sequence[_Applied],
    documents: Mapping[LockKey, Any],
    config: Config,
    *,
    estate: Config,
    reported: set[tuple[str, LockKey]],
) -> tuple[list[_Applied], list[Diagnostic]]:
    """The records to draw again for, and the diagnostics for those refused.

    The decision is :func:`sopuli.apply.may_redraw`, which owns it and knows nothing
    about Oracle. What this adds is the facts it needs and only the run has: the
    ``origin`` staged beside the value, read out of the document this run holds the
    lock on, and how many draws this account has had.

    **One record per account, not per target.** An account refused on three
    targets is one redraw and three re-applications; treating it as three would
    draw three passwords for one account and leave two of them nowhere.

    **A refusal is reported once**, not once per round: ``reported`` carries the
    accounts already explained across the loop's iterations, because the same
    account declines again every time round and a run that said so three times
    would read as three separate refusals.

    **An account that cannot be drawn for declines here rather than raising**
    (:func:`_cannot_draw`): one with no password policy, and one whose policy a
    target sharing the password cannot hold. This run was applying happily until
    the server refused a value -- turning that into a configuration error would
    replace a report of what the estate did with a complaint about the file, part
    way through a run that has already changed databases.
    """
    wanted: list[_Applied] = []
    declined: list[Diagnostic] = []
    seen: set[tuple[str, LockKey]] = set()
    for record in applied:
        if not record.refused or record.binding.secret is None or record.binding.vault is None:
            continue
        key = _lock_key(record.binding)
        identity = (record.binding.account, key)
        if identity in seen:
            continue
        seen.add(identity)
        decision = apply_states.may_redraw(
            _RefusedPassword(record.refused),
            _origin_of(record.binding, documents.get(key)),
            drawn=record.redraws + 1,
        )
        reason = (
            decision.reason
            if not decision.allowed
            else _cannot_draw(config, estate, record.binding)
        )
        if record.source is not None and record.source.stage == PREVIOUS:
            # Ahead of whatever `may_redraw` said, which asks about `pending`'s
            # origin and so would answer a rollback with "no record of where that
            # password came from" -- true of the key and false of the value, which
            # is `previous` and whose provenance is not in doubt (decision #568).
            reason = (
                "a rollback has only the value `previous` holds, "
                "and drawing another would not be one"
            )
        if reason is None:
            wanted.append(record)
            continue
        if identity not in reported:
            reported.add(identity)
            declined.append(
                Diagnostic(
                    level="warning",
                    message=(f"the server refused this password and it was not replaced: {reason}"),
                    code=PASSWORD_NOT_REDRAWN,
                    account=record.binding.account,
                )
            )
    return wanted, declined


def _cannot_draw(config: Config, estate: Config, binding: Binding) -> str | None:
    """Why this account cannot be drawn for, or ``None`` when it can.

    :func:`sopuli.generate.policy_for` and :func:`_candidate` are what `creds
    generate` uses, and they *raise* where nothing can be drawn -- which is
    right for a command whose whole job is drawing, and wrong here, where the
    run is already part way through an estate. So the refusal is caught and
    becomes one more reason a password was not replaced.

    :func:`_require_drawable` draws nothing. It refuses a policy that a target
    sharing the password cannot hold, a target the selectors left out included
    (#1351), and a policy the chain cannot find. The reason is the refusal's own
    message and hint, on one line: a diagnostic has no field for the hint.
    """
    try:
        _require_drawable(binding, config, estate=estate, name=None)
    except ConfigError as refused:
        reason = f"no password can be drawn for it: {refused.message}"
        return f"{reason} -- {refused.hint}" if refused.hint else reason
    return None


def _origin_of(binding: Binding, stored: Any) -> Any:
    """What the document says about where this account's ``pending`` came from.

    ``None`` for every way of not knowing -- no document, no ref, no key -- which is
    the answer :func:`sopuli.apply.may_redraw` treats as "do not redraw". A document
    staged without an ``origin`` and a document nobody has staged into are the same
    fact here, and both self-heal on the next `creds generate`.
    """
    if binding.secret is None or stored is None:
        return None
    return stage_layout(binding.secret).read(stored.data, ORIGIN)


@dataclass(frozen=True)
class _RefusedPassword:
    """:func:`sopuli.apply.may_redraw`'s input, rebuilt from the record.

    The decision asks an *error* whether the password was refused, because that
    is where the answer is when it is first asked. By here the exception is gone
    and its answer is on the record, so this carries it back in the shape the
    decision reads -- rather than the decision growing a second entry point that
    could come to disagree with the first.
    """

    regenerate: bool


@dataclass(frozen=True)
class _Restaged:
    """Which accounts one round of drawing staged a new password for."""

    accounts: tuple[tuple[str, LockKey], ...]
    diagnostics: tuple[Diagnostic, ...]


def _every_target_of(
    accounts: Sequence[tuple[str, LockKey]], applied: Sequence[_Applied]
) -> list[Binding]:
    """Every binding belonging to the accounts that were just redrawn.

    **This is the whole reason a redraw is not just a retry of the target that
    refused.** An account bound to three targets has one password, and staging a
    new one leaves the two that succeeded holding a value the vault no longer
    carries -- so a promotion would then advertise a password most of the estate
    does not have, which is the first of the two orderings UC-1 §3 rules out.

    Re-applying a target that already succeeded is another ``ALTER USER`` and
    nothing worse: `apply` is the convergent verb, and the account it meets on
    the second pass is one whose password it set itself.

    Taken from this run's own results rather than from the config, so the set is
    exactly what was applied -- an account a selector excluded was never in
    ``applied`` and must not be dragged in by a redraw of its neighbour
    (invariant 5).
    """
    wanted = set(accounts)
    return [
        record.binding
        for record in applied
        if record.binding.secret is not None
        and record.binding.vault is not None
        and (record.binding.account, _lock_key(record.binding)) in wanted
    ]


def _marked(binding: Binding, stored: Any) -> bool:
    """Whether ``binding``'s ``pending`` in ``stored`` carries the rollover mark."""
    if stored is None or binding.secret is None:
        return False
    return bool(stage_layout(binding.secret).read(stored.data, ROLLOVER) == RETAINING)


def _restage(
    wanted: Sequence[_Applied],
    documents: dict[LockKey, Any],
    stores: Mapping[str, SecretStore],
    config: Config,
    *,
    estate: Config,
    manager: LockManager,
    run: Invocation,
) -> _Restaged:
    """Draw a password for each refused account and stage it, one write per document.

    :class:`sopuli.generate.DocumentWrite` builds the patch, which is what puts the
    ``origin`` beside the value without this function having to know that it must: a
    drawn candidate is ``generated``, and the rule that the two go in one write
    stays one implementation rather than two that can drift.

    ``documents`` is **updated in place** with what came back. A promotion writes
    against the version read at the start of the run and staging has moved it, so
    a stale entry would turn every redrawn document's promotion into a
    compare-and-set conflict with this run's own write.
    """
    emitter = run.emitter()
    drawn: list[tuple[str, LockKey]] = []
    notes: list[Diagnostic] = []
    for key, records in _redraws_by_document(wanted).items():
        # A redraw replaces a rollover rotation's `pending` with another that
        # carries its mark (#1224): the re-apply that follows reaches targets
        # the first draw already set, and must not end the window there.
        stored = documents.get(key)
        candidates = tuple(
            replace(candidate, rollover=_marked(candidate.binding, stored))
            for candidate in staging.draw_once(
                [record.binding for record in records],
                lambda binding: _candidate(
                    binding, config, estate=estate, name=None, supplied=None, enforce=True
                ),
            )
        )
        # Sent as each password is drawn, before the write that stages it, so a
        # write that fails still leaves the draw on the stream -- and never the
        # value, which this event's closed payload has no room for. One per
        # password, as `_announce_draws` sends them.
        for candidate in staging.one_per_password(candidates):
            emitter.event(
                run.document,
                "password.generated",
                account=candidate.binding.account,
                data={"vault": key.store, "path": key.path, "stage": PENDING},
            )
        stored = documents.get(key)
        manager.check(key)
        written = write_credential(
            stores[key.store],
            key.path,
            staging.DocumentWrite(key=key, candidates=candidates).patch(stage=PENDING),
            cas=0 if stored is None else stored.version,
        )
        documents[key] = stores[key.store].read(key.path)
        # The one write that staged them all, once it has landed. A write that
        # raised ends the run, and `run.finished` carries why.
        emitter.event(
            run.document,
            "vault.write",
            data={**_vault_event(key, documents[key]), "stage": PENDING},
        )
        for record in records:
            drawn.append((record.binding.account, key))
            notes.append(
                Diagnostic(
                    level="warning",
                    message=(
                        "the server refused this password, so another was drawn and staged as "
                        f"v{written.reported}: {record.outcome.detail or 'no message was given'}"
                    ),
                    code=PASSWORD_REDRAWN,
                    account=record.binding.account,
                )
            )
    return _Restaged(accounts=tuple(drawn), diagnostics=tuple(notes))


def _redraws_by_document(wanted: Sequence[_Applied]) -> dict[LockKey, list[_Applied]]:
    """Accounts to redraw, grouped into the write that will stage them.

    Accounts of one application refused on the same run share a document, and UC-1
    §3's rule is that one document is one write however many accounts land in it --
    one write per account would be one version per account, all but the last
    describing a state nobody intended.
    """
    grouped: dict[LockKey, list[_Applied]] = {}
    for record in wanted:
        grouped.setdefault(_lock_key(record.binding), []).append(record)
    return grouped


def _splice(applied: Sequence[_Applied], again: Sequence[_Applied]) -> list[_Applied]:
    """This run's results with the re-applied accounts' rows replaced.

    Replaced rather than appended: a redrawn account was applied twice, and the
    row belonging in ``results[]`` is the second -- it carries the outcome of the
    password the estate ended up with. Appending would report one account on one
    target twice, the first row describing a password no longer staged anywhere.

    ``redraws`` accumulates across rounds, because :func:`_apply_estate` builds
    fresh records that have never heard of it. That is what stops the budget
    resetting every time round the loop. ``encryption`` accumulates for the same
    reason: a password the first pass sent in clear crossed the network even
    where the second pass sent nothing (#697).
    """
    replacements = {(record.binding.account, record.binding.target): record for record in again}
    spliced: list[_Applied] = []
    for record in applied:
        fresh = replacements.pop((record.binding.account, record.binding.target), None)
        spliced.append(
            record
            if fresh is None
            else replace(
                fresh,
                redraws=record.redraws + 1,
                encryption=worse_encryption(record.encryption, fresh.encryption),
            )
        )
    # Anything left is an account that was not in the original pass, which cannot
    # happen -- a redraw narrows the estate rather than widening it -- and is
    # appended rather than dropped, because losing a row this run applied would
    # leave a mutation in no document at all.
    spliced.extend(replacements.values())
    return spliced


def _promote_documents(
    applied: Sequence[_Applied],
    documents: Mapping[LockKey, Any],
    stores: Mapping[str, SecretStore],
    *,
    manager: LockManager,
    run: Invocation,
    left_out: Mapping[LockKey, Sequence[Binding]] | None = None,
) -> tuple[dict[LockKey, _Promotion], LockStolenError | None]:
    """Promote every document whose targets all confirmed, and only those.

    Invariant 7's ordering, and the one place in this command where the two
    groupings meet: results arrive per (account, target) and the commit is per
    document, so the gate is *every pair belonging to the accounts in this
    document*.

    **Every pair the config declares, not every pair this run visited**
    (decision #406). ``left_out`` is the pairs the promotion needs and a selector
    excluded (:func:`_left_out`); a document with any is not promoted however well
    the run's own pairs went, because a run cannot confirm a target it never asked.

    A document nobody staged into is not promoted and is not a failure -- a run
    that read `current` is a repair, and the vault already holds what it should.

    **The fence is re-read before each promotion**, which is the vault write UC-1
    §8 cares about most: it is the one that makes a password visible to
    applications. A takeover found here ends the run with the documents already
    promoted reported and the rest left alone -- the same abort
    :func:`_apply_estate` performs, at the other end of the run.
    """
    promotions: dict[LockKey, _Promotion] = {}
    for key, records in _by_document(applied).items():
        # A skipped row never owes the write itself: the skip kept in the group
        # is there to hold the document back, and promoting its stage would be
        # the breach of invariant 7 it exists to stop.
        owing = [
            record
            for record in records
            if record.source is not None
            and apply_states.promotes(record.source.stage)
            and record.outcome.state != apply_states.SKIPPED
        ]
        if not owing:
            promotions[key] = _Promotion(None, "the vault already holds what was applied")
            continue
        # Whether every row the run did not skip confirmed. A failure is the
        # reason before a skip is: the same run again may fix it, and a skip's
        # remedy (`--force`) is the wrong one for a target that is down.
        confirmed = apply_states.summarise_document(
            record.outcome.state
            for record in records
            if record.outcome.state != apply_states.SKIPPED
        )
        if left_out is not None and left_out.get(key):
            # A guardrail skip inside the run is named too, as SOPULI-W050, by
            # the same rule. The wider run that SOPULI-W027 asks for would skip
            # the same pair again, and W027 does not say so (#1364).
            promotions[key] = _Promotion(
                None,
                "this run was narrower than the promotion, so the vault was left as it was",
                promotable=True,
                skipped=_skipped_pairs(records) if confirmed else (),
                held=HELD_NARROWED,
            )
            continue
        if not confirmed:
            promotions[key] = _Promotion(
                None,
                "not every target confirmed, so the vault was left as it was",
                promotable=True,
                held=HELD_UNCONFIRMED,
                unconfirmed=_held_by(records),
            )
            continue
        skipped = _skipped_pairs(records)
        if skipped:
            promotions[key] = _Promotion(
                None,
                "a guardrail skipped a target this password is for, "
                "so the vault was left as it was",
                promotable=True,
                skipped=skipped,
                held=HELD_SKIPPED,
            )
            continue
        try:
            manager.check(key)
        except LockStolenError as stolen:
            return promotions, stolen
        promotions[key] = _write_promotion(key, owing, documents[key], stores[key.store])
        _promotion_event(key, promotions[key], run)
    return promotions, None


def _require_kubectl(bindings: Sequence[Binding], run: Invocation) -> None:
    """Look for `kubectl` while the plan is built, where a binding needs it (#1711).

    Found missing, a run that would write a Secret's key (C19) is refused with
    exit 5, before any database or vault change: the write would otherwise fail
    after the promotion and leave the application on the old password. A dry run,
    or a run with only ExternalSecret refreshes (C18), gets ``SOPULI-W080`` and
    goes on, because C18 says the refresh never changes a run's outcome.
    """
    refreshes = sorted(
        {describe(binding.external_secret) for binding in bindings if binding.external_secret}
    )
    writes = sorted(
        {
            describe_secret_key(binding.kubernetes_secret)
            for binding in bindings
            if binding.kubernetes_secret
        }
    )
    if not refreshes and not writes:
        return
    if find_kubectl() is not None:
        return
    if writes and not run.dry_run:
        raise KubectlNotFoundError(writes)
    run.document.warn_in_text(kubectl_not_found(refreshes, writes))


def _refresh_external_secrets(
    applied: Sequence[_Applied],
    promotions: Mapping[LockKey, _Promotion],
    *,
    doubted: frozenset[LockKey] = frozenset(),
) -> dict[ExternalSecretRef, Refresh]:
    """Ask ESO to refresh each ExternalSecret whose document this run promoted (C18).

    Once per distinct ExternalSecret, after every promotion, so one that reads
    two documents is not refreshed between them. A document that was not
    promoted is not refreshed: ESO would copy the same `current` again.

    ``doubted`` is `creds rotate`'s documents whose read-back disagreed or
    failed (§8 step 8). An ExternalSecret that reads one is not asked: ESO
    would copy whatever the vault serves, which may not be what the databases
    hold. It gets ``SOPULI-W078`` saying so, and ESO reads at its next
    ``refreshInterval`` as it would without the block.
    """
    refs: list[ExternalSecretRef] = []
    held: set[ExternalSecretRef] = set()
    for record in applied:
        binding = record.binding
        if binding.external_secret is None or binding.secret is None or binding.vault is None:
            continue
        key = _lock_key(binding)
        promotion = promotions.get(key)
        if promotion is None or promotion.version is None:
            continue
        if key in doubted:
            held.add(binding.external_secret)
        else:
            refs.append(binding.external_secret)
    refreshes = {
        refresh.external_secret: refresh
        for refresh in refresh_all([ref for ref in refs if ref not in held], now=utc_now())
    }
    for ref in held:
        refreshes[ref] = Refresh(
            ref,
            "the vault's read-back did not show the promoted password, so ESO was not asked",
            attempted=False,
        )
    return refreshes


def _refresh_for(
    record: _Applied,
    promotions: Mapping[LockKey, _Promotion],
    refreshes: Mapping[ExternalSecretRef, Refresh],
) -> Refresh | None:
    """The refresh that followed this row's promotion, or ``None``."""
    binding = record.binding
    if binding.external_secret is None or binding.secret is None or binding.vault is None:
        return None
    promotion = promotions.get(_lock_key(binding))
    if promotion is None or promotion.version is None:
        return None
    return refreshes.get(binding.external_secret)


def _unrefreshed(refreshes: Mapping[ExternalSecretRef, Refresh]) -> list[Diagnostic]:
    """``SOPULI-W078`` for each ExternalSecret ESO was not asked to refresh."""
    return [
        external_secret_not_refreshed(describe(refresh.external_secret), refresh.error)
        for refresh in refreshes.values()
        if refresh.error is not None
    ]


def _write_kubernetes_secrets(
    applied: Sequence[_Applied],
    promotions: Mapping[LockKey, _Promotion],
    *,
    documents: Mapping[LockKey, Any],
    repair: bool = True,
    doubted: frozenset[LockKey] = frozenset(),
) -> dict[KubernetesSecretRef, SecretWrite]:
    """Set each Secret key the run's documents name to its `current` (C19).

    After every promotion, once per key. A key bindings share holds one
    password (`01-configuration.md` §3), so the first row that names it
    decides what it should hold.

    What `current` is after the run: the promoted value where the document
    was promoted, and otherwise the value the vault already held. That second
    case is the repair: a key a failed write left on the old password is set
    on the next `creds apply`. `creds rotate` passes ``repair=False``, so it
    writes only after its own promotions. ``documents`` are the documents as
    the run read them, which give each account's `previous`, a value the key
    may hold before the write.

    Held back, with ``SOPULI-W079``, without running kubectl: a document whose
    promotion write failed, since the vault's `current` is then unknown, and
    `creds rotate`'s documents whose read-back disagreed (``doubted``).
    """
    wanted: dict[KubernetesSecretRef, Wanted] = {}
    held: dict[KubernetesSecretRef, str] = {}
    for record in applied:
        binding = record.binding
        ref = binding.kubernetes_secret
        if ref is None or binding.secret is None or binding.vault is None:
            continue
        if ref in wanted or ref in held:
            continue
        key = _lock_key(binding)
        promotion = promotions.get(key)
        if promotion is not None and promotion.error is not None:
            held[ref] = "the vault's promotion failed, so `current` is not known"
            continue
        if key in doubted:
            held[ref] = "the vault's read-back did not show the promoted password"
            continue
        promoted = promotion is not None and promotion.version is not None
        if not promoted and not repair:
            continue
        want = _wanted_in_secret(record, promotion, documents)
        if want is not None:
            wanted[ref] = want
    writes = {write.ref: write for write in write_all(wanted)}
    for ref, reason in held.items():
        writes[ref] = SecretWrite(ref, error=reason, attempted=False)
    return writes


def _wanted_in_secret(
    record: _Applied, promotion: _Promotion | None, documents: Mapping[LockKey, Any]
) -> Wanted | None:
    """`current` after the run, and the other passwords the key may hold before
    the write, or ``None`` where this row says nothing about `current`.

    The key may hold any password the document held when the run read it,
    `current` or `previous`, so a key one failed write behind is repaired by
    the next promotion or `creds apply`. A key further behind holds a value
    the vault no longer has, and is refused like any unknown value.
    """
    source = record.source
    if source is None:
        return None
    earlier = _previous_as_read(record, documents)
    if promotion is not None and promotion.version is not None:
        known = tuple(one for one in (source.replaces, earlier) if one is not None)
        return Wanted(source.value, known=known)
    # Not promoted: `current` is what the vault held. A run that read `current`
    # applied it; one that read `pending` or `previous` carries it as
    # `replaces`.
    current = source.value if source.stage == CURRENT else source.replaces
    if current is None:
        return None
    return Wanted(current, known=() if earlier is None else (earlier,))


def _previous_as_read(record: _Applied, documents: Mapping[LockKey, Any]) -> Secret | None:
    """The account's `previous` in the document as the run read it, or ``None``."""
    if record.binding.secret is None:
        return None
    stored = documents.get(_lock_key(record.binding))
    if stored is None:
        return None
    previous = stage_layout(record.binding.secret).read(stored.data, PREVIOUS)
    return Secret(previous) if isinstance(previous, str) else None


def _secret_write_for(
    record: _Applied, writes: Mapping[KubernetesSecretRef, SecretWrite]
) -> SecretWrite | None:
    """What happened to this row's Secret key, or ``None``."""
    ref = record.binding.kubernetes_secret
    return None if ref is None else writes.get(ref)


def _secret_written(record: _Applied, writes: Mapping[KubernetesSecretRef, SecretWrite]) -> bool:
    """Whether this run wrote this row's Secret key."""
    write = _secret_write_for(record, writes)
    return write is not None and write.changed


def _written_notes(writes: Mapping[KubernetesSecretRef, SecretWrite]) -> list[str]:
    """One line for each Secret key the run wrote, for the text view, where a
    database row that needed no change would otherwise hide it."""
    return [
        f"set {describe_secret_key(write.ref)} to `current`"
        for write in sorted(
            writes.values(),
            key=lambda one: (one.ref.context, one.ref.namespace, one.ref.name, one.ref.key),
        )
        if write.changed
    ]


def _unwritten(
    applied: Sequence[_Applied], writes: Mapping[KubernetesSecretRef, SecretWrite]
) -> list[Diagnostic]:
    """``SOPULI-W079`` for each Secret key that was not set to `current`."""
    accounts: dict[KubernetesSecretRef, list[str]] = {}
    for record in applied:
        ref = record.binding.kubernetes_secret
        if ref is not None:
            accounts.setdefault(ref, []).append(record.binding.account)
    return [
        kubernetes_secret_not_written(
            describe_secret_key(write.ref), accounts.get(write.ref, []), write.error
        )
        for write in writes.values()
        if write.error is not None
    ]


def _exit_after_secret_writes(code: int, writes: Mapping[KubernetesSecretRef, SecretWrite]) -> int:
    """Exit 4 where the run would have exited 0 and a Secret key was not
    written (C19): the databases and the vault are right, and an application
    may still hold the old password, so the run did only part of its job."""
    if code == int(ExitCode.SUCCESS) and any(not write.ok for write in writes.values()):
        return int(ExitCode.PARTIAL)
    return code


def _skipped_pairs(records: Sequence[_Applied]) -> tuple[tuple[str, str], ...]:
    """The (account, target) pairs a guardrail skipped in one document's group.

    :func:`_by_document` keeps a skipped row only where it would be promoted
    past, so any found here hold the document back (#852).
    """
    return tuple(
        sorted(
            {
                (record.binding.account, record.binding.target)
                for record in records
                if record.outcome.state == apply_states.SKIPPED
            }
        )
    )


def _held_by(records: Sequence[_Applied]) -> tuple[tuple[str, str, str], ...]:
    """(account, target, state) for each row that held a document back, or
    nothing where no row of it confirmed (#1328).

    Only a document with confirmed rows gets ``SOPULI-W066``. Those rows look
    finished in the table, and nothing on them says which other row held the
    promotion. Where every row failed, each row already says why, and the
    verdict counts them.
    """
    states = [record.outcome.state for record in records]
    if not any(state in apply_states.CONFIRMED for state in states):
        return ()
    # Sorted and unique, as `_skipped_pairs` is, so the message reads the same
    # from run to run whatever order the targets were visited in.
    return tuple(
        sorted(
            {
                (record.binding.account, record.binding.target, record.outcome.state)
                for record in records
                if record.outcome.state != apply_states.SKIPPED
                and record.outcome.state not in apply_states.CONFIRMED
            }
        )
    )


def _unconfirmed_promotions(promotions: Mapping[LockKey, _Promotion]) -> list[Diagnostic]:
    """``SOPULI-W066`` for each document a target that did not confirm held back
    (#1328), naming the document and those targets."""
    return [
        promotion_unconfirmed(str(key), promotion.unconfirmed)
        for key, promotion in promotions.items()
        if promotion.unconfirmed
    ]


def _skipped_promotions(promotions: Mapping[LockKey, _Promotion]) -> list[Diagnostic]:
    """``SOPULI-W050`` for each document a guardrail skip held back (#852)."""
    return [
        promotion_skipped(str(key), promotion.skipped, narrowed=promotion.held == HELD_NARROWED)
        for key, promotion in promotions.items()
        if promotion.skipped
    ]


def _same_run_holds_back_again(
    states: Sequence[str], promotions: Mapping[LockKey, _Promotion]
) -> bool:
    """Whether a guardrail skip or a narrowed run is the whole of what makes this run partial.

    Then the run's own repair line would name a run that skips the same pairs,
    or withholds the same promotion, again. So it is not printed, and
    ``SOPULI-W050`` or ``SOPULI-W027`` carries the remedy (#852, #1364).
    """
    held = [one for one in promotions.values() if one.promotable and one.version is None]
    return (
        bool(held)
        and all(one.held in (HELD_SKIPPED, HELD_NARROWED) for one in held)
        and all(
            apply_states.is_confirmed(state) or state == apply_states.SKIPPED for state in states
        )
    )


def _owing(sources: Sequence[tuple[Binding, Source | None]]) -> list[tuple[Binding, bool]]:
    """The bindings whose stage owes the vault a write, and whether it is a forward one.

    ``True`` for a ``pending`` being promoted and ``False`` for a ``previous``
    being rolled back. :func:`_left_out` asks more of the first.
    """
    return [
        (binding, source.stage == PENDING)
        for binding, source in sources
        if source is not None and apply_states.promotes(source.stage)
    ]


def _left_out(
    scope: Sequence[Binding],
    owing: Sequence[tuple[Binding, bool]],
    documents: Mapping[LockKey, Any],
    estate: Config,
) -> dict[LockKey, list[Binding]]:
    """The pairs a promotion needs and this run was narrowed past, per document.

    Invariant 7 says every target confirms before the vault promotes, and UC-1 §5
    says *every target for every account in that document*. A run narrowed by a
    selector visits fewer pairs than that, and a gate that counted only the pairs it
    had visited would let `--target appdb-alpha` promote an account whose other
    target still held the old password, with nothing having failed (decision #406).

    Two kinds of pair are needed, and both are read from the config and the
    document without a login:

    * **the same credential on another target.** Same document, same ref, so one
      promotion moves the password every one of them is supposed to hold;
    * **a sibling account with a `pending` of its own**, on a forward promotion.
      A staged password may already be on that sibling's database -- that is what
      an earlier partial run leaves -- and a promotion that skips it strands it
      there, database ahead of `current`, behind a run that exited 0. A sibling
      with nothing staged has no rotation in flight and is not needed, which is
      what keeps `--account` able to rotate one account in a shared document.

    A rollback asks only the first. It refuses where anything is staged, and a
    sibling's `previous` is not a rollback somebody asked for.

    ``scope`` is every binding the run selected, including the ones that owe
    nothing, so an account applied from `current` or skipped by a guardrail is in
    the run rather than left out of it.

    **"The same credential" is the same place in the same document**: the lock key,
    then the field and the decoded pointer -- not the whole ref, whose raw spelling
    can differ between two targets that address one value.

    **An excluded binding with no store is counted, not skipped**, where its path is
    one being promoted. Its store may resolve only when it is selected, so "no store
    here" is not evidence that it lives somewhere else, and the gate fails closed on
    it rather than promoting past it.
    """
    visited = {(binding.account, binding.target) for binding in scope}
    credentials: dict[LockKey, set[tuple[str, ...]]] = {}
    forward: set[LockKey] = set()
    for binding, is_forward in owing:
        if binding.secret is None or binding.vault is None:
            continue
        key = _lock_key(binding)
        credentials.setdefault(key, set()).add(place_of(binding.secret))
        if is_forward:
            forward.add(key)
    by_path: dict[str, list[LockKey]] = {}
    for key in credentials:
        by_path.setdefault(key.path, []).append(key)

    found: dict[LockKey, list[Binding]] = {}
    for binding in estate.bindings:
        if binding.secret is None or (binding.account, binding.target) in visited:
            continue
        if binding.vault is None:
            for key in by_path.get(normalise_path(binding.secret.path), []):
                found.setdefault(key, []).append(binding)
            continue
        key = _lock_key(binding)
        if key not in credentials:
            continue
        if place_of(binding.secret) in credentials[key] or (
            key in forward and _has_pending(binding, documents)
        ):
            found.setdefault(key, []).append(binding)
    return found


def _declared_estate(config: Config) -> Config:
    """Every binding the file declares, with the stores that resolve without asking.

    For a check that needs the pairs a selector left out, such as the promotion
    gate (decision #406) and the targets that share a drawn password (#1351).
    **It never refuses**: `binding_stores.complete` rejects a
    `SOPULI_VAULT` that names an undeclared store, which is right for a run that
    needs the default and wrong for one that is refused over a binding it excluded.
    Where completing would refuse, the bindings are returned as loaded, and the ones
    left without a store are counted by :func:`_left_out` rather than dropped.

    The ref rules are not applied here (``check_refs=False``) for the same reason:
    a ref the run excluded is not this run's to refuse, and a refusal here would
    leave every binding storeless rather than only that one (#1137).
    """
    try:
        return binding_stores.complete(config, env=os.environ, check_refs=False, estate=config)
    except ConfigError:
        return config


def _has_pending(binding: Binding, documents: Mapping[LockKey, Any]) -> bool:
    """Whether the document holds a staged password for this account."""
    stored = _stored_document(binding, documents)
    if stored is None or binding.secret is None:
        return False
    return apply_states.source_for(stored.data, binding.secret, stage=PENDING) is not None


def _withheld(left_out: Mapping[LockKey, Sequence[Binding]]) -> list[Diagnostic]:
    """``SOPULI-W027`` for each document :func:`_left_out` found pairs for."""
    return [
        promotion_withheld(str(key), [(one.account, one.target) for one in bindings])
        for key, bindings in left_out.items()
    ]


def _owed_promotion(
    record: _Applied, promotions: Mapping[LockKey, _Promotion]
) -> _Promotion | None:
    """The promotion this row was for, or ``None`` where it was for none.

    The one definition of a row a promotion is about (#805, #873). A row is part
    of it when it confirmed and its stage owed one (`apply.promotes`). A sibling
    applied from `current` owed nothing, so its `current` is right, and a skipped
    row was left out of the write (:func:`_by_document`).
    """
    binding, source = record.binding, record.source
    if binding.secret is None or binding.vault is None or source is None:
        return None
    if not apply_states.promotes(source.stage):
        return None
    if not apply_states.is_confirmed(record.outcome.state):
        return None
    return promotions.get(_lock_key(binding))


def _failed_promotion(
    record: _Applied, promotions: Mapping[LockKey, _Promotion]
) -> tuple[_Promotion, Error] | None:
    """The failed promotion write this record's password was part of, and its error."""
    promotion = _owed_promotion(record, promotions)
    if promotion is None or promotion.error is None:
        return None
    return promotion, promotion.error


def _failed_promotions(
    applied: Sequence[_Applied], promotions: Mapping[LockKey, _Promotion], *, rerun: str | None
) -> list[Diagnostic]:
    """``SOPULI-W033`` for each document whose promotion write failed (#805).

    Every row in such a document is confirmed, so without this the run exits 4
    and nothing in the document says why. The accounts named are the ones the
    write was for, from :func:`_failed_promotion`. ``rerun`` is the command's
    repair invocation, or ``None`` after a takeover (:func:`promotion_failed`).
    """
    failures: dict[LockKey, tuple[_Promotion, Error]] = {}
    accounts: dict[LockKey, set[str]] = {}
    rollbacks: set[LockKey] = set()
    for record in applied:
        found = _failed_promotion(record, promotions)
        if found is None:
            continue
        key = _lock_key(record.binding)
        failures[key] = found
        accounts.setdefault(key, set()).add(record.binding.account)
        if record.source is not None and record.source.stage == PREVIOUS:
            rollbacks.add(key)
    diagnostics = []
    for key, (promotion, error) in failures.items():
        diagnostics.append(
            promotion_failed(
                str(key),
                sorted(accounts[key]),
                error.message,
                conflict=promotion.conflict,
                rollback=key in rollbacks,
                rerun=rerun,
            )
        )
    return diagnostics


def _held_back(record: _Applied, promotions: Mapping[LockKey, _Promotion]) -> str | None:
    """Why this row's document was held back without a write, or ``None``.

    For a row the promotion was for (:func:`_owed_promotion`) whose document
    the gate held back (#873). The database has the password and `current` does
    not, so the row is as unfinished as one whose write failed.

    **Not after a takeover.** A document the run never reached has no
    promotion entry, so it is not reported here. The run that took the lock
    may promote that document itself, so this run cannot say that `current` is
    stale. `SOPULI-W011` says the run stopped, and `creds check` says what is
    true.
    """
    promotion = _owed_promotion(record, promotions)
    return None if promotion is None else promotion.held


def _unpromoted(applied: Sequence[_Applied], promotions: Mapping[LockKey, _Promotion]) -> int:
    """The confirmed rows whose document `current` was not moved to.

    The ones whose promotion write failed (:func:`_failed_promotion`) and the
    ones whose document was held back (:func:`_held_back`). The summary counts
    them as failed, not ok: the database took the password and applications
    still fetch the old one from `current`.
    """
    owed = [_owed_promotion(record, promotions) for record in applied]
    return sum(
        1 for one in owed if one is not None and (one.error is not None or one.held is not None)
    )


def _promotion_event(key: LockKey, promotion: _Promotion, run: Invocation) -> None:
    """``vault.promote`` for one document whose compare-and-set was attempted.

    Invariant 7's moment, so it is sent for the write and only the write: a
    document held back because a target did not confirm has no event, and its
    absence after the ``password.applied`` lines is what says so -- the same
    reading a stream cut short by a crash gives. ``promoted_to`` is the version
    the write produced, and ``null`` with an ``error`` is a write the vault
    refused, which is not the same as one never made.
    """
    data: dict[str, Any] = {
        "vault": key.store,
        "path": key.path,
        "promoted_to": promotion.version,
    }
    if promotion.error is not None:
        data["error"] = promotion.error.to_dict()
    run.emitter().event(run.document, "vault.promote", data=data)


def _by_document(applied: Sequence[_Applied]) -> dict[LockKey, list[_Applied]]:
    """Results grouped by the document their account's credential lives in.

    **An account a guardrail skipped on every one of its targets is dropped**,
    from the gate and from the promotion alike, which is the same principle the
    exit code applies: it left the run's scope rather than failing inside it.

    Both halves matter and they pull in opposite directions, which is why this is
    stated rather than left to fall out. Promoting a skipped account would move
    its `pending` to `current` while its database still holds the old password --
    advertising a credential nothing has, which is precisely what invariant 7
    exists to prevent. But letting it *gate* the document would mean one
    permanently guarded account -- a `DBA` grant somebody is not going to give up
    -- blocking promotion for every neighbour sharing the path, on every run,
    for ever. Dropping it does neither: its `pending` stays staged and its
    neighbours promote.

    **A skip is kept where it would be promoted past** (#852): the row owes the
    document a write (its stage is `pending`, or `previous` on a rollback) and
    the same credential confirmed on another target. The guardrails read each
    database, so one account can hold `DBA` on one target and not on another.
    The promotion then moves one password for all of those targets, and the
    skipped one still holds the old password, so promoting would advertise a
    credential that target does not have. A skipped row is not confirmed, so it
    holds the document back.

    **The same credential is the same place in the same document**, the field
    and the decoded pointer: :func:`~sopuli.config.password_keys.place_of`, which
    :func:`_left_out` and every "same password" check use too (#847). It is
    not the account name: one account can have a field per target in one
    document, and a confirmation on one field does not move the other.

    Every other skip is dropped. A row applied from `current` owes no write, so
    its skip moves nothing. A credential that confirmed nowhere else is either
    skipped everywhere, or held back already by the failure on its other
    target, which is then the reason given.
    """
    confirmed_elsewhere = {
        _credential(record.binding)
        for record in applied
        if apply_states.is_confirmed(record.outcome.state)
    } - {None}
    grouped: dict[LockKey, list[_Applied]] = {}
    for record in applied:
        credential = _credential(record.binding)
        if credential is None:
            continue
        key = credential[0]
        if record.outcome.state == apply_states.SKIPPED and not (
            record.source is not None
            and apply_states.promotes(record.source.stage)
            and credential in confirmed_elsewhere
        ):
            continue
        grouped.setdefault(key, []).append(record)
    return grouped


def _write_promotion(
    key: LockKey, owing: Sequence[_Applied], stored: Any, store: SecretStore
) -> _Promotion:
    """The one compare-and-set that makes a rotation visible to applications.

    ``cas`` is the version read at the start of this run, under the lock this run
    holds, or the one this run's own reaching-login mark left (#1316,
    :func:`_vault_marks`). A conflict therefore means a writer outside this
    tool, and it is never
    retried: re-reading to merge over them would rewrite fields belonging to
    accounts nobody selected.

    One account may be bound to several targets and so appear several times; the
    promotion is per account, so they are collapsed here rather than written
    once per target.
    """
    entries = []
    for record in _one_per_account(owing):
        source = record.source
        if source is None:  # pragma: no cover - `owing` is filtered on it
            continue
        entries.append(
            apply_states.Promotable(
                binding=record.binding,
                value=source.value,
                replaces=source.replaces,
                policy=record.binding.policy,
                targets=tuple(
                    one.binding.target
                    for one in owing
                    if one.binding.account == record.binding.account
                ),
            )
        )
    patch = apply_states.promotion_patch(entries, at=utc_now(), by=_rotated_by())
    try:
        written = write_credential(store, key.path, patch, cas=_version_of(stored))
    except Exception as error:  # noqa: BLE001 -- a per-document finding
        reported = _finding(error)
        return _Promotion(
            None,
            reported.message,
            promotable=True,
            error=reported,
            conflict=isinstance(error, CasConflictError),
        )
    return _Promotion(
        written.reported,
        f"promoted to v{written.reported}",
        promotable=True,
        mechanism=written.mechanism,
    )


def _one_per_account(records: Sequence[_Applied]) -> list[_Applied]:
    """The first record for each account, in the order they were applied."""
    seen: dict[str, _Applied] = {}
    for record in records:
        seen.setdefault(record.binding.account, record)
    return list(seen.values())


def _version_of(stored: Any) -> int:
    """The document's version, or ``0`` for one that does not exist yet.

    Zero is not a version but an assertion that there is nothing at the path,
    which is `creds generate`'s own reading of it -- and here it should never
    fire, because a promotion follows something having been staged.
    """
    return 0 if stored is None else int(stored.version)


def _rotated_by() -> str:
    """UC-1 §3's `rotated_by` stamp: who ran this.

    The same identity the advisory lock records about its holder
    (:func:`sopuli.lock.record.current_holder`), rather than a second notion of
    who is running -- a document saying one thing and the lock beside it saying
    another would be two answers to the question an audit asks first.
    """
    holder = current_holder()
    return f"{holder.os_user}@{holder.host}"


def _warn_rollover_caveats(
    applied: Sequence[_Applied],
    document: RunDocument,
    *,
    closing: Collection[tuple[str, str]] = (),
) -> None:
    """`SOPULI-W064` for each confirmed change whose kept password the driver
    has a caveat about (#1271), in the JSON and under the text. From the row,
    so `creds apply` setting a held rollover's `pending` again warns too, and
    a change that was refused or not confirmed does not. ``closing`` is what
    `creds rotate --finish-rollover` set out to close in the same run."""
    for record in applied:
        if (record.binding.target, record.binding.account) in closing:
            continue
        if record.rollover_caveat:
            document.warn_in_text(
                rollover_caveat(
                    record.binding.target, record.binding.account, record.rollover_caveat
                )
            )


def _warn_lockouts_ended(applied: Sequence[_Applied], document: RunDocument) -> None:
    """`SOPULI-W077` for each account whose lockout this run's change ended
    (#1551), in the JSON and under the text: the lockout is the server's
    record that somebody tried wrong passwords, and the change erased it."""
    for record in applied:
        if record.lockout_ended:
            document.warn_in_text(
                lockout_ended(
                    record.binding.target,
                    record.binding.account,
                    record.lockout_ended,
                    # Not `changed`: the statement failed after it was sent.
                    ended="ended" if record.changed else "may have ended",
                )
            )


def _lockouts_ahead(
    staged: Iterable[tuple[Binding, str | None]],
    states: Mapping[tuple[str, str], UserState],
    ending: Collection[str],
) -> list[Diagnostic]:
    """`SOPULI-W077` before the change, for a dry run: each login the run
    would change while it is locked out, which ends the lockout (#1551).
    ``staged`` is each binding the run would act on, with the stage it would
    be set from; the caller leaves out the ones the guardrails would skip.
    ``ending`` names the targets whose session said ``change_ends_lockout``."""
    notices: list[Diagnostic] = []
    for binding, stage in staged:
        status = _ends_lockout(
            binding.target in ending, states.get((binding.target, binding.account)), stage
        )
        if status is not None:
            notices.append(
                lockout_ended(binding.target, binding.account, status, ended="would end")
            )
    return notices


def _guardrail_caveats(applied: Sequence[_Applied]) -> list[Diagnostic]:
    """§4's checks that could not be run, as this run's warnings.

    A run-level diagnostic rather than a ``results[].warnings`` entry, and the
    reason is what the reader is being told: the fact that could not be read is a
    grant on a *target*, not a property of an account, so the account list belongs
    inside one message and not spread over forty rows. `creds generate` already
    groups the constraints it cannot check the same way, for the same reason.

    Emitted by `apply` and by `rotate`. `account suspend`, `account
    reset-password` and `account expire-password` emit it through
    :func:`_account_caveats`, which builds the same pairs from their rows. Grouping
    and wording are
    :func:`sopuli.diagnostics.guardrail_diagnostics`', because turning a domain
    object into something an operator reads is that module's job and the remedy it
    appends is a `GRANT` statement -- product knowledge the guardrails deliberately
    do not carry.
    """
    return guardrail_diagnostics(
        [(record.binding.target, caveat) for record in applied for caveat in record.caveats]
    )


def _account_caveats(rows: Sequence[_Suspended | _Expired | _Reset]) -> list[Diagnostic]:
    """:func:`_guardrail_caveats` for the account verbs, whose rows name the target."""
    return guardrail_diagnostics([(row.target, caveat) for row in rows for caveat in row.caveats])


def _caveats_of(review: guardrails.Review | None) -> tuple[guardrails.Caveat, ...]:
    """The caveats an account verb carries on a row the guardrails let through.

    Asked only after the refusal has returned, for `_guardrail_caveats`' rule: an
    account the guardrails turned away was not touched.
    """
    return review.caveats if review is not None else ()


def _carried(error: BaseException) -> bool:
    """Whether the password's statement had gone out when ``error`` was raised.

    The driver's answer (:attr:`DriverError.password_sent`). Any other exception
    came from the tool's own side of the wire, so it carried nothing.
    """
    return isinstance(error, DriverError) and error.password_sent


def _encryption_notices(applied: Sequence[_Applied]) -> list[Diagnostic]:
    """SOPULI-W031/W032 for the targets this run sent a password to (#697).

    Emitted by `apply` and by `rotate`, from the encryption each record carries
    when its password was sent. A record that sent nothing carries ``None`` and
    is not counted.
    """
    return encryption_diagnostics(
        [
            (record.binding.target, record.encryption)
            for record in applied
            if record.encryption is not None
        ]
    )


def _applied_json(
    record: _Applied,
    promotions: Mapping[LockKey, _Promotion],
    refreshes: Mapping[ExternalSecretRef, Refresh],
    writes: Mapping[KubernetesSecretRef, SecretWrite],
) -> dict[str, Any]:
    """One `results[]` entry, once the promotion for its document is known."""
    binding = record.binding
    promotion = None
    if binding.secret is not None and binding.vault is not None:
        promotion = promotions.get(_lock_key(binding))
    failed = _failed_promotion(record, promotions)
    return build_apply_result(
        binding,
        record.outcome,
        source=record.source,
        version=record.version,
        changed=record.changed,
        verified_before=record.verified_before,
        rollover=record.rollover,
        promoted_to=None if promotion is None else promotion.version,
        promotion_error=None if failed is None else failed[1],
        held_back=_held_back(record, promotions),
        mechanism=None if promotion is None else promotion.mechanism,
        overridden=record.overridden,
        attributes=record.attributes,
        duration_ms=record.duration_ms,
        error=record.error,
        redraws=record.redraws,
        refresh=_refresh_for(record, promotions, refreshes),
        secret_write=_secret_write_for(record, writes),
    )


@creds_group.command("finish-rollover")
@select_option
@click.option(
    "--lockout-margin",
    type=click.IntRange(0, 100),
    default=DEFAULT_MARGIN,
    show_default=True,
    help="Refuse to attempt a login within this many tries of the lockout limit.",
)
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Required where `safety.confirm_environments` applies.",
)
@global_options
def creds_finish_rollover(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    lockout_margin: int,
    confirm: bool,
    run: Invocation,
) -> str:
    """End an open password rollover window early.

    While a rollover window is open, both the old and the new password work,
    so applications can move to the new one without an outage. This command
    ends the window, so only the new password works from then on. Run it as a
    follow-up job once applications have had time to read the new password.

    Its purpose is to stop a password working, so most of what it does is
    decide which accounts to leave alone.

    It refuses an account that has a staged `pending`, without spending a
    login. A staged `pending` means the rotation is not finished: the vault's
    `current` is still the old password, and closing the window would stop
    every application that has not received the new one from logging in. Run
    `sopuli creds apply` first.

    It leaves the window open on an account whose database refuses the vault's
    password. That is drift, and the run exits 3. Closing the window there
    would leave no password that works: neither the one applications read nor
    the one that is about to stop working.

    A successful login proves less than usual while a window is open, because
    both passwords work. It cannot tell whether the database holds the vault's
    password or the previous one. A failed login does prove a problem, and that
    is the case worth a login. The `pending` rule above covers the gap: it
    costs nothing, and it catches the case a successful login would miss.

    The command takes no lock and writes nothing to any store, so the advisory
    lock has nothing to protect.

    An account with no open window reports no change. That is the usual result
    for a scheduled job. Oracle accepts the statement silently even when no
    window is open, so a command that issued it anyway would report a change on
    every run.
    """
    document = run.document
    refuse_if_readonly(run.resolved, action="ending a rollover window")

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    config = binding_stores.complete(config, env=os.environ, estate=run.config)
    binding_stores.refuse_unresolved(config, action="ending a rollover window")

    run = _with_estate_safety(run, config)
    refuse_if_readonly(run.resolved, action="ending a rollover window", estate=config)
    plan = plan_builder.build(config, intent=["verify", "rollover_finish"])
    refuse_if_over_limit(run.resolved, plan.blast_radius, action="ending a rollover window")
    bindings = [binding for binding in config.bindings if binding.secret is not None]
    refuse_if_nobody_to_ask(
        _targets_of(config, bindings), run.prompt, action="ending a rollover window"
    )
    _record_plan(
        plan,
        run,
        noun="window",
        confirmation_required=bool(bindings) and _asks_environments(plan, run),
    )
    # The one verb here whose purpose is to stop something working, so the gate
    # is if anything more apt: closing a window early is what takes the old
    # password away from whatever has not been given the new one. Nothing to end
    # is not asked about (#1257). Otherwise the refusals that need no connection
    # come first, and the question after the stores have been read, so a
    # store's refusal does not follow a yes.
    if not bindings:
        document.finish(ExitCode.SUCCESS, Summary())
        return render_plan(plan, noun="window") + "\n\nnothing to end"

    action = "ending a rollover window"
    demand = _refuse_unconfirmable(plan, run, action=action, confirmed=confirm, noun="window")
    keys = _document_keys(bindings)
    stores = _staged_stores(
        _stores_for({key.store for key in keys}, config, run=run),
        run,
    )
    # No lock: this verb writes to no store. The documents are read for one
    # reason -- to know whether a `pending` is staged, and to have something to
    # verify with -- and a read has never needed one.
    documents = _read_documents(keys, stores, run=run)
    # MariaDB ends a window by sending the current value, which a password
    # validation plugin refuses (#1310): said before the question.
    _require_password_value(
        _targets_of(config, bindings), run, config, scopes={}, types=CLOSE_SETS_PASSWORD_TYPES
    )
    if demand is not None:
        _ask_environments(plan, run, demand, action=action, noun="window")
        # Read again after the answer, as `creds generate` does: it can take
        # minutes, and a `pending` staged meanwhile must keep the window open.
        # The first read is what lets a store's refusal come before the question.
        documents = _read_documents(keys, stores, run=run)
    sources = _sources(bindings, documents)

    finished = _finish_estate(
        sources,
        run,
        config,
        margin=lockout_margin,
        preview=run.dry_run,
        guard=_FinishGuard(declared=_declared_accounts(run), selection=selection),
    )

    document.results = [
        build_finish_result(
            record.binding,
            record.outcome,
            user=record.user,
            changed=record.changed,
            duration_ms=record.duration_ms,
            error=record.error,
            unknown_window=record.unknown_window,
        )
        for record in finished
    ]
    # A close §4's checks turned away leaves the old password working with no
    # end date, so it is said whatever the exit code, as `rotate
    # --finish-rollover` says it (#1352).
    document.diagnostics.extend(
        Diagnostic(
            level="warning",
            message=_refused_close_note(record),
            code=ROLLOVER_LEFT_OPEN,
            account=record.binding.account,
            target=record.binding.target,
        )
        for record in finished
        if record.turned_away
    )
    states = [record.outcome.state for record in finished]
    closed = sum(1 for record in finished if record.changed)
    document.finish(_finish_exit_code(finished), summarise_finish(states, changed=closed))

    header = "\n".join(
        [
            render_plan(plan, noun="window"),
            "",
            *render_window_table(
                [
                    (record.binding, record.user, record.unknown_window)
                    for record in finished
                    if record.user is not None
                ]
            ),
        ]
    )
    # The rows are printed under `--dry-run` too. They are not decoration there:
    # a preview still reaches every database, so an unreachable target is a real
    # finding that sets the exit code, and a run exiting 1 with only a plan and a
    # window table on screen would be a non-zero exit nobody could explain. The
    # rows are also the half a preview is *for* -- which accounts would be closed
    # and which would be left open, per account and with the reason.
    rows = [(record.binding, record.outcome, record.changed) for record in finished]
    body = render_finish(
        rows, would_close=sum(1 for one in finished if one.would_close) if run.dry_run else None
    )
    refused = [_refused_close_note(record) for record in finished if record.turned_away]
    return "\n".join([f"{header}\n\n{body}", *render_notices(refused)])


def _finish_exit_code(finished: Sequence[_Finished]) -> int:
    """`creds finish-rollover`'s exit code: the rows' own, except that a close
    §4's checks turned away inside a broad selection is exit 4 (#1352).

    That row is `SKIPPED`, which elsewhere leaves the run at 0. Here it leaves
    the old password working, and on MariaDB, the one product whose close is
    guarded, a window never elapses on its own. A scheduled run judged by its
    exit code must not report success while that is so. Where `--account` named
    the account the row is `ERROR`, which is exit 1 already. A preview exits as
    the run would, as it does for an unreachable target.
    """
    code = check_states.exit_code_for([record.outcome.state for record in finished])
    if code == ExitCode.SUCCESS and any(record.turned_away for record in finished):
        return ExitCode.PARTIAL
    return code


def _refused_close_note(record: _Finished) -> str:
    """`SOPULI-W043`'s message, from `creds finish-rollover`, for a close §4's
    checks turned away (#1352)."""
    return (
        f"the rollover window stays open for {record.binding.account} on "
        f"{record.binding.target}, because the account checks refused the close: "
        f"{record.outcome.detail or 'no reason given'}. The old password works until "
        "the window is closed. Resolve the refusal, then run `sopuli creds finish-rollover` "
        "again"
    )


@dataclass(frozen=True)
class _Finished:
    """One (account, target) after `creds finish-rollover` has looked at it.

    ``user`` is the state as it was **read**, before anything was issued, which
    is what the window table prints. What the run left behind is derived from it
    and ``changed`` in the view, so the two cannot disagree about one account.
    """

    binding: Binding
    outcome: check_states.Outcome
    changed: bool
    user: UserState | None = None
    #: Under ``--dry-run``, whether this account cleared every gate and would
    #: have had its window closed. Always ``False`` on a real run, where
    #: ``changed`` is the answer -- the two are never both meaningful, and one
    #: field serving both would make "would have" and "did" indistinguishable in
    #: the one place it matters.
    would_close: bool = False
    duration_ms: int | None = None
    error: Error | None = None
    #: Whether the window could not be read, on MySQL (#1224): the table says
    #: so rather than "none open".
    unknown_window: bool = False
    #: Whether §4's checks refused the close (#1344), which keeps the window
    #: open. A `SKIPPED` row is otherwise one whose window elapses on its own.
    turned_away: bool = False


def _finish_estate(
    sources: Sequence[tuple[Binding, Source | None]],
    run: Invocation,
    config: Config,
    *,
    margin: int,
    preview: bool,
    manager: LockManager | None = None,
    guard: _FinishGuard | None = None,
) -> list[_Finished]:
    """Every account, target by target, one connection each. `check`'s grouping.

    ``guard`` is what §4's checks need, on a target whose close sets a password
    (:data:`CLOSE_SETS_PASSWORD_TYPES`, #1344). It is built once per run.

    ``manager`` is ``None`` for `creds finish-rollover`, which takes no lock at
    all -- it writes to no store, so there is nothing for the advisory lock to
    protect and an hourly job that blocked rotations would be the worse problem.

    `rotate` passes the one it is holding, because there the DDL below is a
    mutation inside a sequence somebody else can take over mid-run, and UC-1 §8
    is explicit that the fence is re-read before *every* mutating call. Optional
    rather than required so the standalone verb keeps behaving exactly as it did:
    the argument is the lock a caller holds, and a caller that holds none says so.
    """
    by_target = {expanded.name: expanded for expanded in config.expanded_targets}
    grouped: dict[str, list[tuple[Binding, Source | None]]] = {}
    for binding, source in sources:
        grouped.setdefault(binding.target, []).append((binding, source))

    found: list[_Finished] = []
    for name, work in grouped.items():
        found.extend(
            _finish_target(
                by_target[name],
                work,
                run,
                config,
                margin=margin,
                preview=preview,
                manager=manager,
                guard=guard if by_target[name].target.type in CLOSE_SETS_PASSWORD_TYPES else None,
            )
        )
    return found


def _finish_target(
    target: ExpandedTarget,
    work: Sequence[tuple[Binding, Source | None]],
    run: Invocation,
    config: Config,
    *,
    margin: int,
    preview: bool,
    manager: LockManager | None = None,
    guard: _FinishGuard | None = None,
) -> list[_Finished]:
    """One target's worth of accounts, over one connection.

    A target that cannot be reached is a finding rather than a crash -- and here
    it is the harmless direction: a window nobody closed elapses on its own.
    """
    started = time.monotonic()
    session = None
    try:
        try:
            session = _open_session(target, run, config)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            reported = _finding(error)
            elapsed = _elapsed(started)
            return [
                _Finished(
                    binding=binding,
                    outcome=check_states.Outcome(check_states.ERROR, reported.message),
                    changed=False,
                    duration_ms=elapsed,
                    error=reported,
                )
                for binding, _ in work
            ]

        rows = [
            _finish_one(
                binding,
                session,
                source=source,
                margin=margin,
                preview=preview,
                manager=manager,
                guard=guard,
            )
            for binding, source in work
        ]
        return [
            replace(row, unknown_window=windows.window_unknown(row.user, session.scope()))
            if row.user is not None
            else row
            for row in rows
        ]
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


@dataclass(frozen=True)
class _FinishGuard:
    """What §4's checks need on a target whose close sets a password (#1344):
    the declared accounts, and the selection that says whether `--account`
    named one. The close runs only the checks no flag waives, so no `--force`
    reaches it."""

    declared: Collection[str]
    selection: Selection


def _finish_one(
    binding: Binding,
    session: Any,
    *,
    source: Source | None,
    margin: int,
    preview: bool,
    manager: LockManager | None = None,
    guard: _FinishGuard | None = None,
) -> _Finished:
    """One account: read the window, decide, and close it or say why not.

    **With ``guard``, §4's checks run first** (#1344): on MariaDB the close
    sends the current password's value, which changes the account's login, so
    an account `creds apply` would refuse is refused here too. As in
    :func:`_apply_one`, on the account `describe_user` already read, before the
    login and before a preview says what it would do. A refused account keeps
    its window: `ERROR` where `--account` named it, `SKIPPED` otherwise.

    ``attempts=1`` is the whole budget. This verb makes one login per account per
    run and never a second -- UC-1 section 7 mitigation 1 -- and it is declared to
    the guard before it is spent.

    Under ``--dry-run`` the state is read and the login is **not** spent. The
    plan a preview shows is which windows are open and how much is left on them,
    and a login would be a real cost paid for a run that changes nothing.

    **The fence is re-read immediately before the statement**, where a caller holds
    a lock at all (UC-1 §8). Closing a window is a mutation, and it is the one whose
    direction cannot be undone: a window nobody closed elapses on its own, and one
    closed by a run that had already lost the estate cannot be reopened. Narrowed to
    this account's own document, which is §8's per-document rule and the same check
    :func:`_apply_one` makes.

    **A lock error is never a per-account finding**, for the reason it is not one
    in :func:`_apply_one`: the catch-all below would turn "somebody else owns this
    estate now" into a row in the table and carry on closing the next account's
    window. It is re-raised ahead of it, and the run ends.
    """
    started = time.monotonic()
    try:
        user = session.describe_user(binding.account)
        settled = windows.settled_before_closing(user, source, session.scope())
        if settled is not None:
            _left_alone(binding.account, binding.target, settled.state, settled.detail)
            return _Finished(
                binding, settled, changed=False, user=user, duration_ms=_elapsed(started)
            )
        if user is None or source is None:
            # Unreachable: `settled_before_closing` answers both. Restated so a
            # fall-through cannot decide a mutation on a value nobody checked.
            raise ValueError(f"no window to end for {binding.account!r} and no reason given")

        if guard is not None:
            # Only the checks no flag waives (#1344). A MariaDB window never
            # elapses, so a check `creds rotate --force` waived when it opened
            # must not keep it open for good.
            found = guardrails.review(user, declared=guard.declared)
            review = replace(
                found, refusals=tuple(one for one in found.refusals if not one.overridable)
            )
            if not review.permitted:
                turned_away = _turned_away_outcome(binding, review, selection=guard.selection)
                return _Finished(
                    binding,
                    turned_away,
                    changed=False,
                    user=user,
                    duration_ms=_elapsed(started),
                    turned_away=True,
                )

        unknown = windows.window_unknown(user, session.scope())
        if preview:
            would = (
                "would end any old password kept beside `current`"
                if unknown
                else f"would end this window, {windows.remaining(user) or 'time unknown'} early"
            )
            return _Finished(
                binding,
                check_states.Outcome(check_states.IN_SYNC, would),
                changed=False,
                user=user,
                would_close=True,
                duration_ms=_elapsed(started),
            )

        verified = session.verify_password(
            user.name, source.value, method=VERIFY_LOGIN, lockout_margin=margin, attempts=1
        )
        refused = windows.decide(verified, unknown_window=unknown)
        if refused is not None:
            _left_alone(binding.account, binding.target, refused.state, refused.detail)
            return _Finished(
                binding, refused, changed=False, user=user, duration_ms=_elapsed(started)
            )

        if manager is not None:
            manager.check(_lock_key(binding))
        # The vault's `current`, which the login above just verified, is the
        # one to keep (#1271).
        result = session.finish_rollover(user.name, current=source.value)
        if not result.changed:
            # The window closed between the read and the statement -- it elapsed,
            # or another run got there first. Not a failure and not a change:
            # what this run wanted is true, and it is not what made it true.
            return _Finished(
                binding,
                check_states.Outcome(
                    check_states.IN_SYNC,
                    result.detail or "no rollover window is open",
                    verified,
                ),
                changed=False,
                user=user,
                duration_ms=_elapsed(started),
            )
        outcome = windows.closed(user, verified, unknown_window=unknown, sent=result.detail)
    except LockError:
        # Ahead of the catch-all on purpose -- see the docstring. The run ends;
        # it does not report a takeover as one account's bad luck.
        raise
    except Exception as error:  # noqa: BLE001 -- a per-account finding
        reported = _finding(error)
        return _Finished(
            binding,
            check_states.Outcome(check_states.ERROR, reported.message),
            changed=False,
            duration_ms=_elapsed(started),
            error=reported,
        )

    return _Finished(binding, outcome, changed=True, user=user, duration_ms=_elapsed(started))


@creds_group.command("rotate")
@select_option
@click.option(
    "--strategy",
    type=click.Choice(STRATEGIES),
    default=None,
    help=(
        "Rollover strategy. Default: rollover where the database and the account's "
        "profile allow it, staged otherwise. If an account cannot use the strategy "
        "given, the tool refuses the run before it changes anything."
    ),
)
@click.option(
    "--max-age-days",
    type=click.IntRange(1, 100000),
    default=None,
    help="Rotate only what the vault last rotated more than this many days ago.",
)
@click.option(
    "--finish-rollover",
    "finish_windows",
    is_flag=True,
    default=False,
    help=(
        "End every rollover window at the end of the run, once every target has "
        "been applied and verified. Not the same as --strategy direct."
    ),
)
@click.option(
    "--confirm",
    is_flag=True,
    default=False,
    help="Proceed without asking. Required where there is nobody to ask.",
)
@click.option(
    "--lockout-margin",
    type=click.IntRange(0, 100),
    default=DEFAULT_MARGIN,
    show_default=True,
    help="Refuse to attempt a login within this many tries of the lockout limit.",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help=GUARDRAIL_WAIVER_HELP,
)
@global_options
def creds_rotate(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    strategy: str | None,
    max_age_days: int | None,
    finish_windows: bool,
    confirm: bool,
    lockout_margin: int,
    force: bool,
    run: Invocation,
) -> str:
    """Draw a new password, set it on every target, and promote it.

    The steps are generate, apply, verify and promote, in that order. Nothing
    is promoted until every target has confirmed the new password, so the
    `current` that applications read is always a password the whole estate
    already accepts. A run that stops part way leaves `pending` staged and the
    databases it reached changed. `creds apply` finishes that run, and under
    the rollover strategy there is no outage in the meantime. On MySQL, a
    target this run did not reach gets no window when `creds apply` sets it.

    Running `creds generate`, `creds apply` and `creds check` one after another
    is not the same. Each of those commands takes and releases its own lock.
    Between them, another run could stage a different `pending`, and `apply`
    would then promote a password that this operator never generated. This
    command holds one lock for all the steps, and checks before every change
    that it still holds the lock. A run that has lost its lock stops, instead
    of applying a password the vault no longer holds.

    It always checks every target first, the same checks as `creds apply
    --preflight`. A rotation changes every target it selects. Without the
    check, it could find on the tenth target a problem that was there from the
    start, after nine databases already hold a password that no application
    has been given.

    `--max-age-days` reads the age from the vault, never from the database.
    The vault keeps one `rotated_at` value per secret path, however many
    targets share it, so there is nothing to combine across databases. The
    command does not select an account that has no `rotated_at` value. A
    newly adopted estate has none, and treating them as old would make the
    first scheduled run rotate every credential in it.

    If staging fails, the run stops before it changes any database. A
    rotation that staged two documents, failed on a third, and applied the two
    anyway would leave a mixed estate that is hard to reason about.

    After the promotion, the command reads `current` back from the vault. A
    store can acknowledge a write and then return the old value, for example
    from a read replica that is behind its primary, and an application would
    then read the old password. The run names the accounts, shows
    SOPULI-W012 and exits 4. Nothing needs to be undone; look at the vault,
    not at a database.

    The tool refuses a rotation that leaves out part of a credential, before
    anything is staged. If a selector leaves out another target of a
    credential being rotated, or another account in the same document that has
    a staged password, the run exits 8 and names them. To roll a password out
    to part of an estate at a time, run `creds generate`, then `creds apply`
    per target.

    The tool also refuses a rotation over a staged `pending`, after the checks
    and before anything is staged, and names the accounts. Another run may be
    setting that password on a database now, and a new draw would leave that
    database with a password the vault no longer holds. `creds apply` applies
    and promotes what is staged; `creds generate --overwrite-pending` discards
    it.

    The command does not stage a password for an account that the guardrails
    would skip, because nothing would apply it. The first checks decide this,
    with the same reads the guardrails use. A `pending` that such an account
    already has does not refuse the run: the rotation leaves it alone and
    rotates the other accounts. Under `--force` the account is staged, and its
    `pending` refuses the run, as any other account's does.

    `--finish-rollover` ends the rollover windows at the end of the run, not
    target by target. `--strategy direct` is different: it closes each window
    as it opens it. With `--finish-rollover`, every window stays open until
    every target has been applied and verified, so an application that has not
    yet read the new password can use the old one for the whole run.
    """
    document = run.document
    refuse_if_readonly(run.resolved, action="rotating a password")

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    config = binding_stores.complete(config, env=os.environ, estate=run.config)
    binding_stores.refuse_unresolved(config, action="rotating a password")

    run = _with_estate_safety(run, config)
    refuse_if_readonly(run.resolved, action="rotating a password", estate=config)
    plan = plan_builder.build(
        config,
        intent=[
            "generate",
            "vault_write_pending",
            *_attribute_intent(config),
            "verify",
            "password_set",
            "vault_promote",
        ],
        refreshes=True,
    )
    refuse_if_over_limit(run.resolved, plan.blast_radius, action="rotating a password")
    bindings = [binding for binding in config.bindings if binding.secret is not None]
    refuse_if_nobody_to_ask(_targets_of(config, bindings), run.prompt, action="rotating a password")
    # `_confirm_rotation` asks every real run that has something to rotate.
    _record_plan(plan, run, noun="rotation", confirmation_required=bool(bindings))
    # No-ops outside `--output jsonl`.
    emitter = run.emitter()
    emitter.event(document, "plan.resolved", data=document.plan)

    if not bindings:
        document.finish(ExitCode.SUCCESS, Summary())
        return render_plan(plan, noun="rotation") + "\n\nnothing to rotate"

    # A run nobody can answer is refused before the store and target logins
    # below (#1261). The plan is printed before them too: a target with
    # `auth: prompt` asks for a password at its login (invariant 8).
    if not confirm and not run.dry_run:
        _refuse_unconfirmable_rotation(run)
        _show_plan(plan, run, noun="rotation")

    keys = _document_keys(bindings)
    stores = _staged_stores(
        _stores_for({key.store for key in keys}, config, run=run),
        run,
    )
    # `--max-age-days` leaves a document that is not due unwritten, so it is
    # not counted; telling which are due takes a read before the lock.
    due: set[LockKey] | None = None
    if max_age_days is not None:
        limited = _limited_documents(keys, stores)
        due = {
            _lock_key(one.binding)
            for one in rotation.select(
                [
                    (binding, _document_data(binding, limited))
                    for binding in bindings
                    if _lock_key(binding) in limited
                ],
                max_age_days=max_age_days,
            )
            if one.due
        }
    # A policy that a target sharing a password cannot hold is known from the
    # config, so it is refused before any target login, `--dry-run` included
    # (invariant 4). Only what is due is checked, as the run draws only that.
    # Nothing is drawn. Only the selected targets count here: a target the
    # selectors left out that shares a password is decision #406's refusal
    # (`_refuse_narrow_rotation`), which says to widen the selection. Holding the
    # policy to it first would refuse with a hint to lower `length:`, and the
    # run would still be refused after that (#1351). So the narrowed config is
    # passed as the estate here, and only here.
    for binding in bindings:
        if due is None or _lock_key(binding) in due:
            _require_drawable(binding, config, estate=config, name=None)
    # Only what is due: rotate writes a key or asks ESO only after its own
    # promotion, so a binding that is not due never needs kubectl. Before the
    # question and before any target login.
    _require_kubectl(
        [binding for binding in bindings if due is None or _lock_key(binding) in due], run
    )
    estate = _declared_estate(run.config)
    # Refused here, not warned: the stage is written before the guardrail pass
    # and the databases change before the promotion, so a promotion the store
    # refuses would leave the rotation half done.
    _plan_version_limits(
        keys, stores, run, adds=_adding(stores, stage=True, promote=True, writes=due), refuse=True
    )

    # Before the preview and before the lock (#857), so a refusal is the same for
    # both and holds no lock. Every target the plan names, due or not: a target
    # with nothing due is checked too, which can only refuse more. The checks
    # share one login per target.
    scopes: dict[str, Scope | None] = {}
    _require_encryption(_targets_of(config, bindings), run, config, scopes=scopes)
    _require_attribute_capabilities(bindings, run, config, scopes=scopes)
    _require_password_value(_targets_of(config, bindings), run, config, scopes=scopes)
    _require_connection(_targets_of(config, bindings), run, config, scopes=scopes)

    if run.dry_run:
        # Invariant 8: the plan, the survey, and nothing written anywhere. The
        # documents are read because `--max-age-days` is answered out of them and
        # a read has never needed a lock, and the pre-flight runs because "would
        # this work" is most of what somebody previewing a rotation is asking.
        return _preview_rotation(
            bindings,
            run,
            config,
            plan=plan,
            estate=estate,
            documents=_read_documents(keys, stores, run=run),
            strategy=strategy,
            max_age_days=max_age_days,
            force=force,
            selection=selection,
            finish_windows=finish_windows,
        )

    # Step 1, and it happens before the lock rather than under it: a prompt
    # waiting on a human while holding every lock in the estate would block the
    # scheduled runs nobody asked it about. What is confirmed is the plan -- the
    # blast radius somebody is authorising -- and `--max-age-days` can only
    # narrow that afterwards, which is the safe direction to be surprised in.
    #
    # `safety.confirm_environments` is deliberately *not* also asked here. This gate
    # is unconditional, so the setting could only ever make it weaker, and a second
    # prompt on the runs the setting covers would ask the same question twice for
    # the same answer.
    _confirm_rotation(plan, confirmed=confirm, run=run)

    manager = LockManager(
        stores={name: _lockable(name, config, stores) for name in {key.store for key in keys}},
        correlation_id=document.correlation_id,
        command="creds rotate",
        selection=describe_selection(selection),
        break_expired=_break_expired(run),
        observer=_lock_events(run),
    )

    sequence = _Rotation()
    # Bound before the `try` because every path out of it reads this, including
    # the one that returns a refusal from inside the lock.
    refusal: str | None = None
    writes: dict[KubernetesSecretRef, SecretWrite] = {}
    try:
        # Step 2. One acquisition, held to the end of the sequence, released in
        # the `finally` inside `holding` on every path including this one's
        # early returns -- which is the property that makes this a command
        # rather than three in a row.
        with manager.holding(keys):
            refusal = _rotate_estate(
                bindings,
                run,
                config,
                plan=plan,
                estate=estate,
                stores=stores,
                keys=keys,
                manager=manager,
                margin=lockout_margin,
                strategy=strategy,
                max_age_days=max_age_days,
                finish_windows=finish_windows,
                force=force,
                selection=selection,
                into=sequence,
            )
            # Under the lock, so no other run can promote the document between
            # this run's promotion and its write of the key (C19).
            if refusal is None and sequence.stolen is None:
                writes = _write_kubernetes_secrets(
                    sequence.applied,
                    sequence.promotions,
                    documents=sequence.read,
                    repair=False,
                    doubted=sequence.doubted,
                )
    except LockDeniedError as denied:
        _record_locks(document, manager, denied=denied)
        emitter.event(document, "lock.denied", data=denied_entry(denied))
        raise

    # **After** `holding` has exited, on every path including the refusals
    # `_rotate_estate` returns from inside the lock. `release()` runs in that
    # `finally`, and it is what flips `HeldLock.released` -- so a section built
    # while the lock was still held would report `released: false` for locks this
    # run gives back a moment later, and the document would disagree with the store
    # record. One call, one place, and the ordering is structural rather than a
    # property of where each early return happens to sit.
    _record_locks(document, manager)
    refreshes = _refresh_external_secrets(
        sequence.applied, sequence.promotions, doubted=sequence.doubted
    )
    if refusal is None:
        document.results = sequence.staged_json + [
            _applied_json(record, sequence.promotions, refreshes, writes)
            for record in sequence.applied
        ]
    # Every row, once the lock is let go -- `apply`'s arrangement and for its
    # reason: a row is final only once the promotion is decided. The staging
    # rows come first, as they do in `results[]`. Before the refusal return,
    # because a staging failure is a refusal that still has rows to report.
    _stream_results(run)
    if refusal is not None:
        return refusal
    unchecked = _guardrail_caveats(sequence.applied)
    document.diagnostics.extend(unchecked)
    _warn_rollover_caveats(sequence.applied, document, closing=sequence.closing)
    _warn_lockouts_ended(sequence.applied, document)
    clear = _encryption_notices(sequence.applied)
    document.diagnostics.extend(clear)
    # The invocation that repairs this run, for SOPULI-W033 and the repair line
    # below, so the two name one command.
    rerun = repair_invocation(
        selection=selection,
        config_paths=[str(path) for path in run.config_paths],
        profile=run.profile,
        strategy=strategy,
    )
    failed_promotions = _failed_promotions(
        sequence.applied,
        sequence.promotions,
        rerun=rerun if sequence.stolen is None else None,
    )
    document.diagnostics.extend(failed_promotions)
    skipped_promotions = _skipped_promotions(sequence.promotions)
    document.diagnostics.extend(skipped_promotions)
    unconfirmed_promotions = _unconfirmed_promotions(sequence.promotions)
    document.diagnostics.extend(unconfirmed_promotions)
    unrefreshed = _unrefreshed(refreshes)
    document.diagnostics.extend(unrefreshed)
    unwritten = _unwritten(sequence.applied, writes)
    document.diagnostics.extend(unwritten)
    states = [record.outcome.state for record in sequence.applied]
    changed = sum(
        1 for record in sequence.applied if record.mutated or _secret_written(record, writes)
    )

    if sequence.disagreed:
        # Before the takeover split: a takeover at `--finish-rollover` comes after
        # step 8, and what step 8 found is still true.
        document.diagnostics.append(_unconfirmed(sequence.disagreed, sequence.unread))
    if sequence.stolen is not None:
        # The split `sopuli.lock.errors` leaves to the command, and `rotate` has
        # one more way to have changed something than `apply` does: a staged
        # document is a mutation too, so a takeover found between two writes at
        # step 4 is exit 4 even though no database was reached. Exit 7 asserts
        # nothing happened, and a `pending` somebody has to clean up is
        # something happening.
        document.diagnostics.append(
            Diagnostic(level="error", message=sequence.stolen.message, code=LOCK_LOST)
        )
        code = int(ExitCode.PARTIAL if changed or sequence.documents else ExitCode.LOCK_HELD)
    else:
        code = rotation.exit_code_for(
            staged_failures=sequence.failures,
            applied=states,
            promoted=all(
                one.version is not None for one in sequence.promotions.values() if one.promotable
            ),
            promotable=any(one.promotable for one in sequence.promotions.values()),
            disagreed=len(sequence.disagreed),
            unclosed=sequence.unclosed,
        )
        code = _exit_after_secret_writes(code, writes)

    document.finish(
        code,
        summarise_apply(
            states,
            changed=changed,
            unpromoted=_unpromoted(sequence.applied, sequence.promotions),
        ),
    )
    # The repair invocation (decision #264), on the runs it is a remedy for.
    # Withheld after a takeover for the reason `render_apply` documents, and
    # withheld after a read-back disagreement for a different one: re-running
    # `apply` there would converge a database estate that is already converged, and
    # the thing to go and look at is the vault.
    repair = (
        rerun
        if code == ExitCode.PARTIAL and sequence.stolen is None and _apply_owed(sequence, states)
        else None
    )
    table = render_rotate(
        [
            (record.binding, record.outcome, record.mutated or _secret_written(record, writes))
            for record in sequence.applied
        ],
        staged=sequence.documents,
        promoted=sum(1 for one in sequence.promotions.values() if one.version is not None),
        disagreed=sequence.disagreed,
        closed=sequence.closed,
        stopped=None if sequence.stolen is None else str(sequence.stolen),
        repair=repair,
    )
    header = _rotation_header(plan, sequence.selections, max_age_days)
    # See `apply`'s: a warning that cannot be seen in the default output is not
    # surfaced.
    notes = render_notices(
        sequence.caveats
        + [one.message for one in failed_promotions]
        + [one.message for one in skipped_promotions]
        + [one.message for one in unconfirmed_promotions]
        + [one.message for one in unrefreshed]
        + _written_notes(writes)
        + [one.message for one in unwritten]
        + [one.message for one in unchecked]
        + [one.message for one in clear]
        + _lock_notices(manager)
    )
    return "\n".join([f"{header}\n\n{table}", *notes])


def _apply_owed(sequence: _Rotation, states: Sequence[str]) -> bool:
    """Whether `creds apply` has work left after this rotation.

    A read-back disagreement alone owes it nothing: the databases are converged
    and the place to look is the vault. But one document's disagreement does not
    cancel another document's failed target or failed promotion (rows 5 and 7),
    and `apply` is the remedy for those.
    """
    promotions = sequence.promotions.values()
    return apply_states.exit_code_for(
        states,
        promoted=all(one.version is not None for one in promotions if one.promotable),
        promotable=any(one.promotable for one in promotions),
    ) == int(ExitCode.PARTIAL) and not _same_run_holds_back_again(states, sequence.promotions)


def _refuse_staged_rotation(rotating: Sequence[Binding], documents: Mapping[LockKey, Any]) -> None:
    """Refuse a rotation that would stage over a `pending` already there (#769).

    A staged `pending` is a password some run may be putting on a database at
    this moment: an `apply` that took over an expired lock, say. Drawing over it
    would leave that database holding a password the vault has nowhere, so the
    run stops before step 4 and names the accounts. ``rotating`` is what the run
    would stage: an account the guardrails would skip is not in it (#1009).

    **The documents are the ones read under the lock**, so only a run that took
    the lock over can stage between this read and step 4's write. The fence
    check before the write stops this run if that happened first, and the
    write's compare-and-set fails if it happened after. `rotate` has no flag to
    go ahead: `creds apply` finishes what is staged, and `creds generate
    --overwrite-pending` discards it for somebody who means to.
    """
    named = _listed(
        binding.account
        for binding in rotating
        if _is_staged(_stored_document(binding, documents), binding.secret)
    )
    if not named:
        return
    raise RefusedError(
        f"{', '.join(named)} already {_have(named)} a `pending` staged, and this "
        "rotation would draw over it",
        hint=(
            "run `sopuli creds apply` to apply and promote what is staged, or "
            "`sopuli creds generate --overwrite-pending` to discard it first"
        ),
    )


def _refuse_narrow_rotation(
    rotating: Sequence[Binding],
    documents: Mapping[LockKey, Any],
    estate: Config,
) -> None:
    """Refuse a rotation that could not promote what it is about to stage (decision #406).

    `creds apply` narrowed past a pair still changes the databases it was pointed
    at and withholds the promotion, because that is how a rollout is staged. A
    *rotation* has no such reading: it would draw a password, put it on part of
    the estate, and end at UC-1 §8 case 7 by construction, on every run. So the
    same test (:func:`_left_out`) is a refusal here, before anything is staged,
    and the way to rotate part of an estate at a time stays `creds generate`
    followed by `creds apply` per target.

    **The visited set is what is due, not what was selected.** `--max-age-days`
    drops an account from the rotation without dropping it from the selection, so a
    sibling with a `pending` of its own that is not due is exactly as unvisited as
    one a selector excluded.
    """
    left_out = _left_out(rotating, [(binding, True) for binding in rotating], documents, estate)
    if not left_out:
        return
    named = "; ".join(
        f"{key} also needs " + ", ".join(f"{one.account} on {one.target}" for one in bindings)
        for key, bindings in left_out.items()
    )
    raise RefusedError(
        f"this rotation is narrower than the promotion it would owe: {named}",
        hint=(
            "widen the selection to cover them, or stage with `creds generate` and "
            "roll out with `creds apply` one target at a time"
        ),
    )


@dataclass
class _Rotation:
    """What the sequence accumulated, so the caller can report a run that stopped.

    Mutable and passed in, which is the same arrangement ``out`` has in
    :func:`_apply_estate` and for the same reason: a rotation can end at any of
    section 8's steps, and what it had done by then is the run's document. Losing
    it with the exception would leave an operator with an exit code and no record
    of which databases were changed.
    """

    selections: tuple[rotation.Selection, ...] = ()
    #: Documents written at step 4, counted the way the vault counted them -- one
    #: compare-and-set per secret path, not one per account sharing it.
    documents: int = 0
    failures: int = 0
    staged_json: list[dict[str, Any]] = field(default_factory=list)
    staged_rows: list[tuple[Candidate, str, str]] = field(default_factory=list)
    #: The documents as read after staging, which give each account's
    #: `previous` to the Secret write (C19).
    read: dict[LockKey, Any] = field(default_factory=dict)
    applied: list[_Applied] = field(default_factory=list)
    promotions: dict[LockKey, _Promotion] = field(default_factory=dict)
    disagreed: tuple[str, ...] = ()
    #: Step 8's documents that could not be read back. Their accounts are in
    #: ``disagreed`` as well.
    unread: dict[LockKey, Error] = field(default_factory=dict)
    #: Step 8's documents whose read-back disagreed or failed. ESO is not
    #: asked to refresh them: the vault may not serve what was promoted (C18).
    doubted: frozenset[LockKey] = frozenset()
    #: Windows closed by ``--finish-rollover``. ``None`` where it was not asked
    #: for, which is not the same fact as zero.
    closed: int | None = None
    #: The (target, account) pairs ``--finish-rollover`` set out to close, which
    #: get no `SOPULI-W064`: the window it describes is gone (#1271).
    closing: frozenset[tuple[str, str]] = frozenset()
    #: Closes ``--finish-rollover`` attempted and did not make, which make the
    #: run exit 4 (#1347).
    unclosed: int = 0
    stolen: LockStolenError | None = None
    #: The pre-flight's caveats as notes (decision #606), for the end of the run.
    caveats: list[str] = field(default_factory=list)


def _rotate_estate(
    bindings: Sequence[Binding],
    run: Invocation,
    config: Config,
    *,
    plan: Any,
    estate: Config,
    stores: Mapping[str, SecretStore],
    keys: Sequence[LockKey],
    manager: LockManager,
    margin: int,
    strategy: str | None,
    max_age_days: int | None,
    finish_windows: bool,
    force: bool,
    selection: Selection,
    into: _Rotation,
) -> str | None:
    """Section 8's steps 3 to 8, under a lock the caller already holds.

    Returns rendered text where the run is over before it began -- nothing due,
    a pre-flight refusal, a staging failure -- and ``None`` where the caller
    should report what ``into`` accumulated. The split is what keeps the two
    kinds of ending apart: one has no table to print because no database was
    touched, and the other has a table that *is* the report.

    Separate from :func:`creds_rotate` so the `with manager.holding(...)` block
    stays short enough to read. Everything here happens under that lock and none
    of it acquires one.
    """
    document = run.document
    documents = _read_documents(keys, stores, run=run)
    into.selections = _due_for_rotation(bindings, documents, max_age_days)
    rotating = rotation.due(into.selections)
    if not rotating:
        document.finish(ExitCode.SUCCESS, Summary(total=len(into.selections)))
        return _nothing_due(plan, into.selections, max_age_days)
    _refuse_narrow_rotation(rotating, documents, estate)

    # Step 3, and unconditional. Every account about to be rotated, rather than
    # only those the vault already holds something for: there is no `pending`
    # yet, and a first rotation has no `current` either.
    surveyed: dict[tuple[str, str], UserState] = {}
    findings = _preflight(
        rotating, run, config, strategy=strategy, full=True, states=surveyed, rotating=True
    )
    document.diagnostics.extend(_preflight_diagnostics(findings))
    if preflight.refusal(findings) is not None:
        return _refuse_preflight(
            findings, document, header=_rotation_header(plan, into.selections, max_age_days)
        )
    # Decision #606, and `apply`'s rule: printed at the end with the run's other
    # notes.
    into.caveats = caveat_notes(findings)

    # From step 3's reads (#1009): a credential the guardrails would skip is not
    # staged, so a `pending` it already has is not drawn over and does not
    # refuse the run. Not under `--force`, which waives them.
    drawn, skipped = _to_stage(rotating, documents, surveyed, run=run, force=force)

    # Step 4 -- `creds generate`'s write, behind the fence it uses.
    # A rollover rotation marks what it stages (#1224), so a later `creds apply`
    # sets it again without ending the window this run opens on MySQL. Only a
    # driver that keeps a second password on request reads the mark's effect.
    # `_refuse_narrow_rotation` has already ended a run that leaves out a
    # target sharing a password, so `estate` adds nothing here today. It is
    # passed all the same, so the draw does not depend on that refusal staying
    # in front of it (#1351).
    marked = strategy == strategies.ROLLOVER
    writes = staging.group(
        replace(candidate, rollover=marked)
        for candidate in staging.draw_once(
            drawn,
            lambda binding: _candidate(
                binding, config, estate=estate, name=None, supplied=None, enforce=True
            ),
        )
    )
    for write in writes:
        try:
            manager.check(write.key)
        except LockStolenError as lost:
            into.stolen = lost
            return None
        rows = _stage(
            write,
            stores[write.key.store],
            discard=False,
            remedy=FOR_APPLY,
            out=into.staged_json,
            run=run,
        )
        into.staged_rows.extend(rows)
        if any(state == FAILED for _, state, _ in rows):
            into.failures += 1
        else:
            into.documents += 1

    if into.failures:
        document.results = into.staged_json
        document.finish(
            ExitCode.FAILURE, summarise_generate([state for _, state, _ in into.staged_rows])
        )
        header = _rotation_header(plan, into.selections, max_age_days)
        body = render_generate(into.staged_rows)
        return "\n".join(
            [
                f"{header}\n\n{body}\n\nnothing was applied to any database",
                *render_notices(into.caveats),
            ]
        )

    # Re-read: staging bumped every version this run wrote, and the promotion at
    # step 7 compare-and-sets against the version it is promoting from.
    documents = _read_documents(keys, stores, run=run)
    into.read = documents
    sources = _sources(rotating, documents, stage=None)

    # Steps 5 and 6. The guardrail pass is the decision above, from step 3's
    # reads (#998, #1009), and a skipped credential's row says so. Staging
    # writes only the vault, and the check at the point of change asks the
    # database again.
    into.applied, into.stolen = _apply_estate(
        sources,
        run,
        config,
        manager=manager,
        margin=margin,
        strategy=strategy,
        selection=selection,
        force=force,
        surveyed=surveyed,
        decided=skipped,
        rotating=True,
        spend_reach=_vault_marks(documents, stores, manager=manager, run=run),
    )
    if into.stolen is not None:
        return None

    # Step 7. Nothing is promoted that was not confirmed (invariant 7).
    into.promotions, into.stolen = _promote_documents(
        into.applied, documents, stores, manager=manager, run=run
    )
    if into.stolen is not None:
        return None

    # Step 8, on the documents this run actually promoted.
    promoted, into.unread = _read_promoted(into.promotions, stores, run=run)
    into.disagreed, unconfirmed = _read_back(into.applied, into.promotions, promoted)
    into.doubted = frozenset(unconfirmed)

    if finish_windows:
        settled = _settled(into.applied, into.promotions, unconfirmed)
        into.closing = frozenset(
            (record.binding.target, record.binding.account) for record in settled
        )
        left = _left_open(into.applied, settled)
        # Every window `--finish-rollover` was asked for and left open makes the
        # run exit 4 (#1347). These come with a withheld, failed or unconfirmed
        # promotion, which already exits 4; counted all the same, so the rule
        # holds without depending on that.
        into.unclosed = len(left)
        if left:
            # One line for a person, and one entry per pair for a consumer, so
            # that which windows are open is read from `account` and `target`
            # rather than parsed out of the message.
            into.caveats.append(
                _left_open_note(", ".join(f"{account} on {target}" for account, target in left))
            )
            document.diagnostics.extend(
                Diagnostic(
                    level="warning",
                    message=_left_open_note(f"{account} on {target}"),
                    code=ROLLOVER_LEFT_OPEN,
                    account=account,
                    target=target,
                )
                for account, target in left
            )
        try:
            finished = _close_windows(
                settled,
                run,
                config,
                # A document this run did not promote was not written after the
                # read that follows step 4, so that copy is what the vault holds.
                documents={**documents, **promoted},
                margin=margin,
                manager=manager,
                selection=selection,
            )
            into.closed = sum(1 for record in finished if record.changed)
            # A close that did not happen leaves the old password working, so
            # it is said, its pair is no longer counted as closing (#1344), and
            # the run exits 4 (#1347).
            kept = _not_closed(finished)
            into.unclosed += len(kept)
            into.closing = into.closing - {(target, account) for account, target, _ in kept}
            into.caveats.extend(
                _not_closed_note(account, target, reason) for account, target, reason in kept
            )
            document.diagnostics.extend(
                Diagnostic(
                    level="warning",
                    message=_not_closed_note(account, target, reason),
                    code=ROLLOVER_LEFT_OPEN,
                    account=account,
                    target=target,
                )
                for account, target, reason in kept
            )
        except LockStolenError as lost:
            # Every window this run had already closed stays closed, which is why
            # the count is not discarded -- `_close_windows` returns only on the
            # path that finished. What the run must not do is close another.
            into.stolen = lost
    return None


def _document_data(binding: Binding, documents: Mapping[LockKey, Any]) -> Any:
    """The raw body of this account's document, or ``None`` if there is none.

    :func:`rotation.select` reads a ``rotated_at`` out of it and nothing else, so
    a path that does not exist yet is an age of unknown rather than an error --
    which is the ordinary state of an estate before its first rotation.
    """
    stored = _stored_document(binding, documents)
    return None if stored is None else stored.data


def _read_back(
    applied: Sequence[_Applied],
    promotions: Mapping[LockKey, _Promotion],
    documents: Mapping[LockKey, Any],
) -> tuple[tuple[str, ...], set[LockKey]]:
    """Section 8 step 8: does the vault serve what this run just promoted?

    **Only the documents this run promoted are read back.** A document nobody
    staged into was not written, and one whose targets did not all confirm was
    deliberately left alone -- checking either would report a disagreement
    against a value the run never claimed to have put there.

    **A row a guardrail skipped is not read back** (#1000). The rotation staged
    nothing for it (#1009), and the promotion moves only its siblings, so it was
    never meant to change `current`: a `pending` left for it by `creds generate`
    stays where it is. Comparing it with `current` would report a disagreement
    the vault never made. Every other row
    is compared: a sibling applied from `current` checks that the promotion's
    write left that value alone.

    Returns the accounts that disagreed, for the report, and the documents they
    are in, for `--finish-rollover`. A document missing from ``documents``,
    because its read failed, disagrees. One account on two targets has two
    documents, and a stale read of one says nothing about the other.

    The comparison itself is in :func:`sopuli.rotate.disagreements`, which does
    it without revealing either value.
    """
    by_key: dict[LockKey, list[tuple[Binding, Secret, Any]]] = {}
    for record in applied:
        if record.binding.secret is None or record.binding.vault is None:
            continue
        key = _lock_key(record.binding)
        promotion = promotions.get(key)
        if promotion is None or promotion.version is None or record.source is None:
            continue
        if record.outcome.state == apply_states.SKIPPED:
            continue
        entry = (record.binding, record.source.value, _data_at(key, documents))
        by_key.setdefault(key, []).append(entry)
    entries = [entry for one in by_key.values() for entry in one]
    unconfirmed = {key for key, one in by_key.items() if rotation.disagreements(one)}
    return rotation.disagreements(entries), unconfirmed


def _read_promoted(
    promotions: Mapping[LockKey, _Promotion],
    stores: Mapping[str, SecretStore],
    *,
    run: Invocation,
) -> tuple[dict[LockKey, Any], dict[LockKey, Error]]:
    """Section 8 step 8's read: each document this run promoted, and no other.

    A document whose promotion failed is not read. The run already knows that
    the vault does not serve its password, and that store may be the one that
    has just stopped answering (UC-1 section 8, row 7).

    **A read that fails, in any way, is a finding, not the end of the run.** Every database
    already has the new password, so the run's rows must still be reported.
    The document is left out of what is returned, and
    :func:`sopuli.rotate.disagreements` counts a missing document as a
    disagreement: the run cannot say what the vault serves. The error is
    returned with the store's own message, for the diagnostic.
    """
    keys = [key for key, promotion in promotions.items() if promotion.version is not None]
    documents: dict[LockKey, Any] = {}
    unread: dict[LockKey, Error] = {}
    for key in keys:
        try:
            documents.update(_read_documents([key], stores, run=run))
        except Exception as error:  # noqa: BLE001 -- a per-document finding, as at step 7
            unread[key] = _finding(error)
    return documents, unread


def _settled(
    applied: Sequence[_Applied],
    promotions: Mapping[LockKey, _Promotion],
    unconfirmed: set[LockKey],
) -> list[_Applied]:
    """The records whose document the vault serves with what was applied.

    `--finish-rollover` closes windows only for these. Closing a window removes
    the old password from the database. Where `current` still holds the old
    password, because the promotion was withheld or failed, or because step 8
    could not confirm it (``unconfirmed``, from :func:`_read_back`), the old
    password is the one applications fetch. A document that owed no promotion
    is settled: the vault already held what was applied.
    """
    settled = []
    for record in applied:
        binding = record.binding
        if binding.secret is None or binding.vault is None:
            continue
        key = _lock_key(binding)
        promotion = promotions.get(key)
        if promotion is None or key in unconfirmed:
            continue
        if promotion.promotable and promotion.version is None:
            continue
        settled.append(record)
    return settled


def _left_open(applied: Sequence[_Applied], settled: Sequence[_Applied]) -> list[tuple[str, str]]:
    """The confirmed (account, target) pairs whose windows `--finish-rollover`
    leaves alone.

    Account and target, because :func:`_settled` decides per document, and one
    account on two targets may be closed on one and left open on the other.
    """
    kept = {id(record) for record in settled}
    return sorted(
        {
            (record.binding.account, record.binding.target)
            for record in applied
            if id(record) not in kept
            and record.binding.secret is not None
            and apply_states.is_confirmed(record.outcome.state)
        }
    )


def _left_open_note(pairs: str) -> str:
    """`SOPULI-W043`'s message, for the pairs ``pairs`` names."""
    return (
        f"--finish-rollover left the rollover window open for {pairs}, because the vault "
        "may not serve the new password. Run `sopuli creds finish-rollover` once `current` "
        "holds it; where the promotion did not happen, `sopuli creds apply` promotes it first"
    )


def _not_closed(finished: Sequence[_Finished]) -> list[tuple[str, str, str]]:
    """The windows `--finish-rollover` tried to close and did not, as account,
    target and the row's reason. Not one whose window had already closed,
    `IN_SYNC`, nor one this database cannot end early and that elapses on its
    own, `SKIPPED`. A `SKIPPED` row that §4's checks turned away is one."""
    return [
        (record.binding.account, record.binding.target, record.outcome.detail or "")
        for record in finished
        if not record.changed
        and (
            record.turned_away
            or record.outcome.state not in (check_states.IN_SYNC, windows.SKIPPED)
        )
    ]


def _not_closed_note(account: str, target: str, reason: str) -> str:
    """`SOPULI-W043`'s message for a window the close itself left open (#1344)."""
    return (
        f"--finish-rollover left the rollover window open for {account} on {target}, "
        f"because the close was not made: {reason}. Run `sopuli creds finish-rollover` "
        "once that is resolved"
    )


def _data_at(key: LockKey, documents: Mapping[LockKey, Any]) -> Any:
    stored = documents.get(key)
    return None if stored is None else stored.data


def _close_windows(
    applied: Sequence[_Applied],
    run: Invocation,
    config: Config,
    *,
    documents: Mapping[LockKey, Any],
    margin: int,
    manager: LockManager,
    selection: Selection,
) -> list[_Finished]:
    """`--finish-rollover`: end every window this run opened, once it is over.
    One row per window it tried to close; the caller counts the closes and
    reports the ones that did not happen (:func:`_not_closed`).

    **At the end of the run rather than per target**, which is the difference
    between this and `--strategy direct`. Direct closes each window as it opens
    it, so an application whose database is reached first loses the old password
    while nine more targets are still being changed; this leaves every window
    open until the whole estate has been applied, verified and promoted.

    **Only accounts this run actually confirmed**, and the filter is why the
    sequencing is safe: an account whose apply failed still has applications
    authenticating with a password that only its open window is keeping alive,
    and closing it because its neighbours succeeded would turn a partial
    rotation into an outage. The caller passes only the records whose vault
    document serves the new password (:func:`_settled`), for the same reason.

    **The fence still applies here**, which is why the manager is handed down.
    This is the last mutation of the run and the furthest from step 2, so it is
    the one most likely to be issued after a lease has gone -- and a window closed
    by a run that no longer owns the estate cannot be reopened. A takeover found
    here raises, the same as one found at step 5.
    """
    # Only where the run left a window open: `rollover.active` is true. A row
    # with it false had none, and a row without it is one whose window this
    # run could not read and did not open (#1254). On MySQL only `--strategy
    # rollover`'s changes are true; the others discarded the old password
    # already (#1224), so closing again would spend a login and report a
    # window nobody opened.
    confirmed = [
        record.binding
        for record in applied
        if apply_states.is_confirmed(record.outcome.state)
        and record.binding.secret is not None
        and (record.rollover is None or record.rollover.get("active") is True)
    ]
    if not confirmed:
        return []
    return _finish_estate(
        _sources(confirmed, documents),
        run,
        config,
        margin=margin,
        preview=False,
        manager=manager,
        guard=_FinishGuard(declared=_declared_accounts(run), selection=selection),
    )


def _unconfirmed(accounts: Sequence[str], unread: Mapping[LockKey, Error]) -> Diagnostic:
    """Section 8 step 8's finding, as the diagnostic a scheduler reads.

    Named accounts rather than a count, for the reason the closing line gives:
    the exit code says 4 and so does a run with half its targets failed, and what
    separates them is which accounts and what to go and look at.

    A document that could not be read back is named with the store's message,
    so that the reader can tell an unreachable vault from a stale one.
    """
    message = "the vault did not read back the password this run applied, for: " + ", ".join(
        sorted(accounts)
    )
    for key, error in sorted(unread.items(), key=lambda item: (item[0].store, item[0].path)):
        message += f"; could not read `{key.store}:{key.path}`: {error.message}"
    return Diagnostic(level="error", message=message, code=ROTATION_UNCONFIRMED)


def _reach(radius: Any) -> str:
    """How much of the estate a run reaches, as a phrase an operator can read.

    This is what the confirmation prompt interpolates. It must not interpolate the
    :class:`~sopuli.plan.BlastRadius` itself, which is a frozen dataclass: the
    question would read `draw a new password for BlastRadius(targets=1, accounts=1,
    environments=('dev',)) account(s) and promote it?` -- a repr in the last
    sentence an operator sees before a whole estate's passwords change.

    Targets **and** accounts, because the two differ exactly where sharing
    happens and that difference is what the person answering needs: `1 account on
    11 targets` and `11 accounts on 1 target` are very different things to say
    yes to, and `BlastRadius` carries both for this reason. The environments come
    along because they are what `confirm_environments` is about.
    """
    accounts = f"{radius.accounts} account{'' if radius.accounts == 1 else 's'}"
    targets = f"{radius.targets} target{'' if radius.targets == 1 else 's'}"
    where = f"{accounts} on {targets}"
    if radius.environments:
        named = ", ".join(f"`{name}`" for name in radius.environments)
        where = f"{where} in {named}"
    return where


def _refuse_unconfirmable_rotation(run: Invocation) -> None:
    """Refuse a rotation nobody can answer: a profile with `confirm: false`, or
    no terminal. The half of :func:`_confirm_rotation` that needs no connection,
    so `creds rotate` calls it before its logins as well (#1261)."""
    _refuse_if_profile_unattended(run, action="rotating a password")
    if not _can_prompt():
        raise RefusedError(
            "rotating a password needs confirmation, and there is nobody here to ask",
            hint=(
                "pass --confirm to answer in advance, or --dry-run to see the plan "
                "without touching anything"
            ),
        )


def _confirm_rotation(plan: Any, *, confirmed: bool, run: Invocation) -> None:
    """Section 8 step 1: print the plan and ask, unless somebody already answered.

    The same shape `lock break` has, and for the reasons :func:`_confirm_break`
    gives: the plan goes to **stderr** so that `--output json` cannot be used to
    skip a confirmation, and a run with nobody to ask is refused rather than left
    to click's EOF abort -- which tells an operator that it stopped and not what
    to type instead.

    **`rotate` asks and `apply` does not**, which is a difference worth stating
    rather than leaving to be noticed. `apply` converges an estate on what the
    vault already holds; the value it puts on a database is one somebody has
    already staged and reviewed. `rotate` *invents* the value, replaces what
    every application is using, and does it across the whole selection in one
    pass -- so section 8 puts a confirmation in front of it and section 5 does
    not.

    The estate-wide `safety.confirm_environments` setting is not asked as well.
    This prompt is unconditional, so the setting could only make it weaker, and
    a second prompt would ask the same question twice.
    """
    if confirmed:
        return
    _refuse_unconfirmable_rotation(run)
    question = f"draw a new password for {_reach(plan.blast_radius)} and promote it?"
    # Sent only where somebody is actually asked: a stream that stops here is a run
    # waiting on a person, and a consumer watching it should be able to tell that
    # from a run that hung. `--confirm` answered in advance, so nothing is waiting
    # and nothing is sent.
    run.emitter().event(run.document, "confirmation.required", data={"prompt": question})
    _show_plan(plan, run, noun="rotation")
    _confirm(question, abort=True, err=True)


def _preview_rotation(
    bindings: Sequence[Binding],
    run: Invocation,
    config: Config,
    *,
    plan: Any,
    estate: Config,
    documents: Mapping[LockKey, Any],
    strategy: str | None,
    max_age_days: int | None,
    force: bool,
    selection: Selection,
    finish_windows: bool = False,
) -> str:
    """`--dry-run`: the plan, what is due, and whether the estate would take it.

    It names the value each SQL Server target due would be sent
    (:func:`_value_versions`), as a note.

    **The pre-flight runs**, which is what makes `--dry-run` worth typing here
    rather than only reading the plan. It writes nothing and takes no lock, and
    "show me what this would do, and tell me whether it would work" is the
    question somebody previewing a rotation is actually asking. A refusal under
    `--dry-run` is still a refusal: the estate would not have taken this.

    **It forecasts the guardrail pass** as `apply --dry-run --preflight` does
    (#997): each credential the real run would skip on every target is
    `SOPULI-W055`, asked of the accounts the survey read. Every binding due
    counts, because the run decides what to stage from the same reads. Each
    other account a guardrail refuses on its own target is `SOPULI-W060`
    (#1116), and a named one exits 1, as the run stops on it. Under `--force`,
    only the checks no flag waives refuse.

    **No `results`.** The plan and the selection table already say what would
    happen, at the grain it would happen at, and a second vocabulary for "would
    have" is a state nobody can act on -- which is `creds generate`'s rule and
    the same one.
    """
    document = run.document
    selections = _due_for_rotation(bindings, documents, max_age_days)
    header = _rotation_header(plan, selections, max_age_days)
    rotating = rotation.due(selections)
    if not rotating:
        document.finish(ExitCode.SUCCESS, Summary(total=len(selections)))
        return _nothing_due(plan, selections, max_age_days)
    # A refusal under `--dry-run` is still a refusal, as the pre-flight's is.
    _refuse_narrow_rotation(rotating, documents, estate)

    read: dict[tuple[str, str], UserState] = {}
    caveats: list[Diagnostic] = []
    ending: set[str] = set()
    findings = _preflight(
        rotating,
        run,
        config,
        strategy=strategy,
        full=True,
        states=read,
        rotating=True,
        rollover_caveats=caveats,
        ending=ending,
    )
    document.diagnostics.extend(_preflight_diagnostics(findings))
    if preflight.refusal(findings) is not None:
        return _refuse_preflight(findings, document, header=header)
    # The run's own decision, from the same reads (#1009): a credential the
    # guardrails would skip is not staged, so its `pending` refuses nothing.
    drawn, skipped = _to_stage(rotating, documents, read, run=run, force=force)
    # `SOPULI-W064` (#1271), for what the run would stage: the run itself
    # warns from each confirmed change. Not under `--finish-rollover`, which
    # would close each window before the run ends.
    staged = set() if finish_windows else {(binding.target, binding.account) for binding in drawn}
    for caveat in caveats:
        if (caveat.target, caveat.account) in staged:
            document.warn_in_text(caveat)
    # `SOPULI-W077` (#1551): a locked-out login the run would change.
    for notice in _lockouts_ahead(((binding, PENDING) for binding in drawn), read, ending):
        document.warn_in_text(notice)
    # After the refusal, as in `apply`: a run the survey stops never reaches the
    # pass.
    shared = _shared_among(rotating)
    skipped_ahead, named_shared = _guardrail_pass_ahead(
        shared, read, declared=_declared_accounts(run), force=force, selection=selection
    )
    document.diagnostics.extend(skipped_ahead)
    refused_ahead, named = _rotation_refused_ahead(
        rotating, skipped, shared=shared, selection=selection
    )
    document.diagnostics.extend(refused_ahead)
    # What the run would stage, not every due binding: the guardrails skip
    # the rest.
    versions = _value_versions(_targets_of(config, drawn), run, config)
    document.diagnostics.extend(versions)

    stopped = named + named_shared
    document.finish(
        ExitCode.FAILURE if stopped else ExitCode.SUCCESS,
        Summary(total=len(rotating), failed=stopped),
    )
    # Decision #606: a survey that passed with a check missing says so in the text
    # too.
    return "\n".join(
        [
            f"{header}\n\nnothing was rotated (--dry-run)",
            *render_notices(
                caveat_notes(findings)
                + [one.message for one in [*versions, *skipped_ahead, *refused_ahead]]
            ),
        ]
    )


def _rotation_header(
    plan: Any, selections: Sequence[rotation.Selection], max_age_days: int | None
) -> str:
    """The plan, and -- where `--max-age-days` narrowed it -- what it selected.

    The age table is printed only when the flag was given, for the reason
    :func:`~sopuli.output.rotate_view.render_selection_table` gives: without it
    every account is due and the table carries no information the plan above it
    does not already have.
    """
    if max_age_days is None or not selections:
        return render_plan(plan, noun="rotation")
    return "\n".join([render_plan(plan, noun="rotation"), "", *render_selection_table(selections)])


def _due_for_rotation(
    bindings: Sequence[Binding], documents: Mapping[LockKey, Any], max_age_days: int | None
) -> tuple[rotation.Selection, ...]:
    """:func:`sopuli.rotate.select` over each binding's document, saying under
    `--debug` why `--max-age-days` left an account out.
    """
    selections = rotation.select(
        [(binding, _document_data(binding, documents)) for binding in bindings],
        max_age_days=max_age_days,
    )
    for one in selections:
        if not one.due:
            PLANNING.debug(
                "%s on %s not due: %s", one.binding.account, one.binding.target, one.reason
            )
    return selections


def _nothing_due(
    plan: Any, selections: Sequence[rotation.Selection], max_age_days: int | None
) -> str:
    """Exit 0, and why -- which is not the same message as an empty selection.

    "Nothing is old enough" is the ordinary, healthy result of a scheduled
    rotation and must not read like "your selector matched nothing". The table
    above it has already shown every account's age, so the line only has to name
    the threshold that filtered them.
    """
    header = _rotation_header(plan, selections, max_age_days)
    return f"{header}\n\nnothing is older than --max-age-days {max_age_days}; nothing was rotated"


@creds_group.command("status")
@select_option
@click.option(
    "--max-age-days",
    type=click.IntRange(1, 100000),
    default=None,
    help="Mark accounts the vault last rotated more than this many days ago.",
)
@global_options
def creds_status(
    selectors: tuple[str, ...],
    targets: tuple[str, ...],
    accounts: tuple[str, ...],
    groups: tuple[str, ...],
    applications: tuple[str, ...],
    max_age_days: int | None,
    run: Invocation,
) -> str:
    """List the estate's accounts: age, vault version, lock state and rollover.

    The command makes no login attempt, takes no lock and changes nothing. It
    reads dictionary views and the vault's secret documents, so it is safe to
    run at any time, against production.

    The AGE column comes from the vault's `rotated_at` value, and
    `--max-age-days` marks accounts by it. The vault keeps one value per secret
    path, however many targets share it, so there is nothing to combine across
    databases. The database's own password-change date is shown beside it, as
    DB_PW_CHANGED, and the command never acts on it. The two dates come from
    different clocks. A row where they differ a lot can point to drift, and it
    costs no login to notice.

    The command does not tell you whether a password works; `creds check` spends
    a login to find out. A row here shows `UNVERIFIABLE` because nothing was
    tried, not `IN_SYNC`.

    It does report, without a login: an account that the config declares and
    the database does not have, an account that is locked or expired, a
    password that was staged and never applied, and an open rollover window.
    """
    document = run.document

    selection = selected(selectors, targets, accounts, groups, applications)
    refuse_unknown(run.config, selection)
    config = _narrow(run.config, selection)
    document.selection = selection.as_json() or None

    config = binding_stores.complete(config, env=os.environ, estate=run.config)
    binding_stores.refuse_unresolved(config, action="taking an inventory")

    run = _with_estate_safety(run, config)
    plan = plan_builder.build(config, intent=["none"])
    refuse_if_over_limit(run.resolved, plan.blast_radius, action="taking an inventory")
    document.plan = plan.as_json(confirmation_required=False)

    bindings = list(config.bindings)
    if not bindings:
        document.finish(ExitCode.SUCCESS, Summary())
        return render_plan(plan, noun="account") + "\n\nnothing to inventory"

    keys = _document_keys(bindings)
    stores = _staged_stores(
        _stores_for({key.store for key in keys}, config, run=run),
        run,
    )
    documents = _read_documents(keys, stores, run=run)

    rows: list[_Surveyed] = []
    for name, work in _grouped(bindings).items():
        rows.extend(
            _survey_target(
                _expanded(config, name),
                work,
                run,
                config,
                documents=documents,
                stores=stores,
                max_age_days=max_age_days,
            )
        )

    document.results = [
        build_status_result(one.row, duration_ms=one.duration_ms, error=one.error) for one in rows
    ]
    found = [one.row for one in rows]
    document.finish(
        # Exit 3 is drift, which this verb cannot observe, so it never exits 3.
        # A target it could not reach is exit 1 -- an inventory with a hole in
        # it must not look complete, which is the same argument `check` makes
        # about a survey. A refusal about one account is not a hole: the run
        # exits with the refusal's own code, such as 9 (#1635).
        status_states.exit_code_for(found),
        summarise_status(found),
    )
    return f"{render_plan(plan, noun='account')}\n\n{render_status_table(found)}"


@dataclass(frozen=True)
class _Surveyed:
    """One row, with what it cost and what went wrong."""

    row: Row
    duration_ms: int | None = None
    error: Error | None = None


def _expanded(config: Config, name: str) -> ExpandedTarget:
    return next(one for one in config.expanded_targets if one.name == name)


def _targets_of(config: Config, bindings: Sequence[Binding]) -> list[ExpandedTarget]:
    """The targets ``bindings`` are on, in the config's order."""
    named = {binding.target for binding in bindings}
    return [one for one in config.expanded_targets if one.name in named]


def _survey_target(
    target: ExpandedTarget,
    bindings: Sequence[Binding],
    run: Invocation,
    config: Config,
    *,
    documents: Mapping[LockKey, Any],
    stores: Mapping[str, SecretStore],
    max_age_days: int | None,
) -> list[_Surveyed]:
    """One target's worth of accounts, over one connection.

    A target that cannot be reached is a row rather than a crash, which is
    `doctor`'s rule and `check`'s. The vault half of the row is still filled in:
    the version and the age came from a document that was read before any
    database was dialled, and an inventory that threw them away because a
    listener was down would be answering less than it knows.
    """
    started = time.monotonic()
    session = None
    try:
        try:
            session = _open_session(target, run, config)
        except Exception as error:  # noqa: BLE001 -- a per-target finding
            reported = _finding(error)
            elapsed = _elapsed(started)
            return [
                _Surveyed(
                    _row(
                        binding,
                        user=None,
                        outcome=check_states.Outcome(check_states.ERROR, reported.message),
                        documents=documents,
                        stores=stores,
                        max_age_days=max_age_days,
                    ),
                    duration_ms=elapsed,
                    error=reported,
                )
                for binding in bindings
            ]

        return [
            _survey_one(
                binding,
                session,
                documents=documents,
                stores=stores,
                max_age_days=max_age_days,
            )
            for binding in bindings
        ]
    finally:
        if session is not None:
            with suppress(Exception):
                session.close()


def _survey_one(
    binding: Binding,
    session: Any,
    *,
    documents: Mapping[LockKey, Any],
    stores: Mapping[str, SecretStore],
    max_age_days: int | None,
) -> _Surveyed:
    """One account: read its state, read its document, conclude nothing about the
    password.

    There is no `verify_password` call in here and there is not meant to be. The
    one assertion `tests/test_cli_creds_status.py` makes about every case is that
    the session recorded no attempt.
    """
    started = time.monotonic()
    try:
        user = session.describe_user(binding.account)
        try:
            rollover: bool | None = session.scope().supports(PASSWORD_ROLLOVER)
        except Exception:  # noqa: BLE001 -- the column says it does not know
            rollover = None
    except Exception as error:  # noqa: BLE001 -- a per-account finding
        reported = _finding(error)
        # A refusal about this account alone keeps its own exit code and is
        # that account's reason, as in `report history`'s `_database_date`:
        # the target answered, so it is not counted as unreachable (#1635).
        refused_exit = (
            int(error.exit_code) if isinstance(error, DriverError) and error.about_account else None
        )
        return _Surveyed(
            _row(
                binding,
                user=None,
                outcome=check_states.Outcome(check_states.ERROR, reported.message),
                documents=documents,
                stores=stores,
                max_age_days=max_age_days,
                refused_exit=refused_exit,
            ),
            duration_ms=_elapsed(started),
            error=reported,
        )
    return _Surveyed(
        _row(
            binding,
            user=user,
            outcome=None,
            documents=documents,
            stores=stores,
            max_age_days=max_age_days,
            rollover_supported=rollover,
        ),
        duration_ms=_elapsed(started),
    )


def _row(
    binding: Binding,
    *,
    user: UserState | None,
    outcome: check_states.Outcome | None,
    documents: Mapping[LockKey, Any],
    stores: Mapping[str, SecretStore],
    max_age_days: int | None,
    rollover_supported: bool | None = None,
    refused_exit: int | None = None,
) -> Row:
    """Assemble one row from the vault half and the database half.

    ``outcome`` is passed in only where the database half failed and the state is
    already decided; otherwise :func:`sopuli.status.decide` reads it off the two
    halves. Both paths fill the vault columns, for the reason `_survey_target`
    gives.
    """
    stored = _stored_document(binding, documents)
    data = None if stored is None else stored.data
    credential = _quietly_read(binding, stores)
    age = status_states.age_days(status_states.rotated_at(data, binding))
    return Row(
        binding=binding,
        outcome=outcome or status_states.decide(user, credential, data, binding),
        version=None if stored is None else shown_version(stored),
        age=age,
        user=user,
        over_age=status_states.exceeds(age, max_age_days),
        rollover_supported=rollover_supported,
        refused_exit=refused_exit,
    )


def _quietly_read(binding: Binding, stores: Mapping[str, SecretStore]) -> StoredSecret | None:
    """The account's credential, or ``None`` for any reason at all.

    Swallowing is right here and nowhere else in this file. A malformed document
    -- a ref landing on a map, a stage on a scalar -- is a real finding that
    `check` and `apply` refuse over, and it is *this* verb's job to render the
    row that shows the estate around it rather than to abort the survey. The
    state comes back `UNVERIFIABLE` saying the vault holds nothing readable,
    which is true and is what an inventory should say.
    """
    with suppress(Exception):
        return _stored_credential(binding, stores)
    return None


if __name__ == "__main__":  # pragma: no cover
    main()
