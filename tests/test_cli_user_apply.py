"""`sopuli user apply` for application accounts on Oracle, on fake sessions (UC-4).

Tier 0. The planner is tested on its own in `test_provision.py`, and the
Oracle statements and reads in `tests/driver/`. Here: the command's gates, its
order, the vault read, its JSON and its exit codes. The sessions are opened
through `_open_sql_session`, as `sql run`'s tests open them, and the store is a
:class:`~sopuli.store.MemoryStore`.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner, Result
from jsonschema import Draft202012Validator

from conftest import WriteConfig
from sopuli import cli as sopuli_cli
from sopuli import user_apply
from sopuli.cli import cli
from sopuli.config.model import Quota
from sopuli.driver import registry
from sopuli.driver.mysql.scope import SystemUserError
from sopuli.driver.postgres.scope import SuperuserError
from sopuli.driver.protocol import (
    ACCOUNT_ALTERATION,
    ACCOUNT_CREATION,
    ENCRYPTION_NONE,
    PROFILE_MANAGEMENT,
    ROLE_ADMIN,
    AuthenticationError,
    DriverError,
    Encryption,
    Scope,
    UnsupportedCapabilityError,
    UserState,
)
from sopuli.exit_codes import ExitCode
from sopuli.output import user_apply_view
from sopuli.output.document import SCHEMA_VERSION
from sopuli.provision import Action, ActionKind, Desired, Finding, Observed, RoleGrantState
from sopuli.secrets import Secret
from sopuli.store import MemoryStore
from test_cli_sql_run import (
    FakeSession,
    exit_of,
    terminal,  # noqa: F401 -- a fixture
)

RUN_SCHEMA = json.loads(
    (
        Path(__file__).resolve().parents[1]
        / "docs"
        / "schemas"
        / f"sopuli-run-{SCHEMA_VERSION}.schema.json"
    ).read_text(encoding="utf-8")
)

RUN_AS = "  run_as: { username: dba_alpha, auth: { method: env, password_env: DBA_ALPHA_PW } }\n"

CONFIG = """version: 1
defaults:
RUN_AS  vault: vault-dev
vaults:
  vault-dev:
    type: hashicorp
    addr: http://127.0.0.1:8200
    mount: kv
    kv_version: 2
    auth: { method: token }
policies:
  app-standard:
    account: { profile: acme_app_prof }
targets:
  - name: appdb-alpha
    type: oracle
    dsn: db-alpha.example.com:1521/ALPHA
    admin: { username: C##SOPULI_SVC, auth: { method: env } }
  - name: appdb-beta
    type: oracle
    dsn: db-beta.example.com:1521/BETA
    admin: { username: C##SOPULI_SVC, auth: { method: env } }
applications:
  - name: acme
    accounts: [acme_app_user]
    secret_template: "vault-dev:apps/acme/{target}#DB_CREDENTIALS/{account}"
    policy: app-standard
    roles: [acme_app_role]
    oracle:
      default_tablespace: acme_data
      temporary_tablespace: temp
      quota: { acme_data: unlimited }
""".replace("RUN_AS", RUN_AS)

ACCOUNT = "acme_app_user"
CURRENT = "Current-Kestrel-4417"
PENDING = "Pending-Heron-8820"


def converged(**changes: Any) -> Observed:
    """``acme_app_user`` as the config declares it."""
    observed = Observed(
        exists=True,
        roles=(RoleGrantState("ACME_APP_ROLE", True),),
        direct_privileges=(),
        default_tablespace="ACME_DATA",
        temporary_tablespace="TEMP",
        quotas=(Quota("ACME_DATA", "UNLIMITED"),),
        owns_segments=False,
        maintained_roles=frozenset({"CONNECT"}),
        profile="ACME_APP_PROF",
    )
    return replace(observed, **changes)


MISSING = Observed(
    exists=False,
    roles=(),
    direct_privileges=(),
    default_tablespace=None,
    temporary_tablespace=None,
    quotas=(),
    owns_segments=False,
    maintained_roles=frozenset({"CONNECT"}),
    profile=None,
)


class ProvisionSession(FakeSession):
    """A run-as session that holds accounts as :class:`Observed`, and changes them."""

    def __init__(
        self,
        target: str,
        *,
        accounts: dict[str, Observed] | None = None,
        lacks: tuple[str, ...] = (),
        matching: tuple[str, ...] = (),
        grant_error: BaseException | None = None,
        vendor_maintained: bool = False,
    ) -> None:
        super().__init__(target)
        self.accounts = {name.upper(): one for name, one in (accounts or {}).items()}
        self.lacks = lacks
        self.matching = matching
        self.grant_error = grant_error
        #: What `create_account` raises, before it records anything.
        self.create_error: BaseException | None = None
        self.vendor_maintained = vendor_maintained
        self.capabilities = frozenset({ACCOUNT_CREATION, ROLE_ADMIN, ACCOUNT_ALTERATION})
        #: What `accounts_matching` raises, such as a missing capability.
        self.matching_error: Exception | None = None
        #: What `resolve_role` raises, such as a role every account holds.
        self.resolve_error: Exception | None = None
        #: Each role `resolve_role` was asked about.
        self.resolved: list[str] = []
        self.created: list[tuple[str, str]] = []
        #: Roles on the target, by name, which an account to create may clash with.
        self.role_names: frozenset[str] = frozenset()
        self.applied: list[Action] = []
        self.observed: list[str] = []
        #: Each ``databases`` a read was given, on SQL Server.
        self.observed_databases: list[tuple[str, ...]] = []
        #: Each ``account`` the plan's check was given: an existing one's name.
        self.checked_accounts: list[str | None] = []
        #: Each ``declared`` the plan's check was given.
        self.checked_declared: list[frozenset[str]] = []
        #: Each ``desired`` the plan's check was given.
        self.checked_desired: list[Desired | None] = []
        #: Each ``attributes`` the plan's check was given.
        self.checked_attributes: list[frozenset[str]] = []
        #: Each ``desired`` `create_account` was given.
        self.created_desired: list[Desired] = []
        #: The account `create_account` leaves; Oracle's, with no role, if unset.
        self.after_create: Observed | None = None

    def scope(self) -> Scope:
        return Scope(
            type="pdb",
            read_write=True,
            capabilities=self.capabilities,
            encryption=Encryption(method=ENCRYPTION_NONE, hint="require NNE or TLS"),
        )

    def observe_account(self, account: str, databases: Sequence[str] | None = None) -> Observed:
        """``databases`` is SQL Server's; the other drivers take none."""
        self.observed.append(account)
        if databases is not None:
            self.observed_databases.append(tuple(databases))
        return self.accounts.get(account.upper(), MISSING)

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
        self.checked_accounts.append(account)
        self.checked_declared.append(declared)
        self.checked_desired.append(desired)
        self.checked_attributes.append(attributes)
        if create is not None and create.upper() in self.role_names:
            return (*self.lacks, f"account {create.upper()}: a role of that name exists")
        return self.lacks

    def describe_user(self, account: str) -> UserState:
        return UserState(
            name=account.upper(),
            status="OPEN",
            password_file_member=False,
            vendor_maintained=self.vendor_maintained,
        )

    def resolve_role(self, role: str) -> str | None:
        """UC-2's `role:` question, which `user apply` asks on MySQL, MariaDB
        and SQL Server before it plans."""
        self.resolved.append(role)
        if self.resolve_error is not None:
            raise self.resolve_error
        return role

    def accounts_matching(
        self, *, profile: str | None = None, role: str | None = None
    ) -> tuple[str, ...]:
        if self.matching_error is not None:
            raise self.matching_error
        return self.matching

    def create_account(self, account: str, secret: Secret, desired: Desired) -> None:
        if self.create_error is not None:
            raise self.create_error
        self.created.append((account, secret.reveal()))
        self.created_desired.append(desired)
        self.accounts[account.upper()] = self.after_create or converged(roles=())

    def apply_action(self, account: str, action: Action, desired: Desired) -> bool:
        self.applied.append(action)
        held = self.accounts[account.upper()]
        if action.kind is ActionKind.GRANT:
            if self.grant_error is not None:
                raise self.grant_error
            granted = RoleGrantState(action.subject.upper(), True)
            self.accounts[account.upper()] = replace(held, roles=(*held.roles, granted))
            return True
        if action.kind is ActionKind.DEFAULT_ROLE:
            return False
        if action.kind is ActionKind.ATTRIBUTE and action.subject == "profile":
            self.accounts[account.upper()] = replace(held, profile=str(action.value).upper())
        return True

    @property
    def changes(self) -> list[Any]:
        return [*self.created, *self.applied]


@pytest.fixture
def estate(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """One session per target name, kept across runs, and one store.

    ``sessions`` maps a target to its :class:`ProvisionSession`, made on first
    use where the test gave none. ``opened`` lists each opening. ``writes``
    counts the store's writes after the test seeded it.
    """
    store = MemoryStore()
    writes = {"count": 0}
    seeding = {"on": True}
    real_write = store.write

    def write(path: str, data: Any, *, cas: int | None) -> int:
        if not seeding["on"]:
            writes["count"] += 1
        return real_write(path, data, cas=cas)

    monkeypatch.setattr(store, "write", write)
    sessions: dict[str, ProvisionSession] = {}
    opened: list[str] = []
    #: An exception a target's connection raises, by target name.
    refuse: dict[str, Exception] = {}

    def open_session(target: Any, run: Any, config: Any, as_user: str | None) -> Any:
        opened.append(target.name)
        if target.name in refuse:
            raise refuse[target.name]
        if target.name not in sessions:
            sessions[target.name] = ProvisionSession(target.name)
        session = sessions[target.name]
        session.closed = False
        return session

    monkeypatch.setattr("sopuli.cli._open_sql_session", open_session)
    monkeypatch.setattr("sopuli.cli.connect", lambda vault, **_: store)
    monkeypatch.setenv("DBA_ALPHA_PW", "not-used-by-a-fake")
    monkeypatch.setenv("VAULT_TOKEN", "not-used-by-a-fake")
    return {
        "store": store,
        "sessions": sessions,
        "opened": opened,
        "refuse": refuse,
        "writes": writes,
        "seeding": seeding,
    }


def seed(estate: dict[str, Any], target: str, **stages: str) -> None:
    """The account's document on ``target``, with ``current`` and ``pending``."""
    body: dict[str, Any] = {}
    if "current" in stages:
        body["DB_CREDENTIALS"] = {ACCOUNT: stages["current"]}
    if "pending" in stages:
        body["pending"] = {ACCOUNT: stages["pending"]}
    estate["store"].write(f"apps/acme/{target}", body, cas=0)


def apply(
    write_config: WriteConfig, *args: str, config: str = CONFIG, json_out: bool = False
) -> Result:
    path = write_config(config)
    output = ["--output", "json"] if json_out else []
    return CliRunner().invoke(cli, ["--config", str(path), *output, "user", "apply", *args])


def document(result: Result) -> dict[str, Any]:
    """The run document on stdout. A real run prints its plan to stderr first."""
    loaded: dict[str, Any] = json.loads(result.stdout)
    Draft202012Validator(RUN_SCHEMA).validate(loaded)
    return loaded


def only(estate: dict[str, Any], *targets: str) -> None:
    """Give each named target a session holding nothing, before the run."""
    for target in targets:
        estate["sessions"][target] = ProvisionSession(target)


def message(result: Result) -> str:
    return click.unstyle(str(result.exception) if result.exception else result.output)


def changed_on(estate: dict[str, Any], targets: Iterable[str]) -> list[Any]:
    return [change for target in targets for change in estate["sessions"][target].changes]


# ----------------------------------------------------------------- creating ---


def test_creates_missing_with_vault_current(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    seed(estate, "appdb-alpha", current=CURRENT)

    result = apply(write_config, "--target", "appdb-alpha", json_out=True)

    loaded = document(result)
    assert result.exit_code == ExitCode.SUCCESS, result.output
    session = estate["sessions"]["appdb-alpha"]
    assert session.created == [(ACCOUNT, CURRENT)]
    assert [(a.kind, a.subject) for a in session.applied] == [(ActionKind.GRANT, "ACME_APP_ROLE")]
    (row,) = loaded["results"]
    assert (row["state"], row["changed"]) == ("CREATED", True)
    assert [(a["kind"], a["applied"]) for a in row["actions"]] == [
        ("create", True),
        ("grant", True),
    ]
    assert CURRENT not in result.output


def test_refuses_missing_current_names_generate(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    seed(estate, "appdb-alpha", pending=PENDING)

    result = apply(write_config, "--target", "appdb-alpha")

    assert exit_of(result) == ExitCode.FAILURE, result.output
    assert "creds generate --promote" in message(result)
    assert estate["sessions"]["appdb-alpha"].changes == []


def test_creates_with_current_while_pending_staged_and_says_run_creds_apply(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §5.1: the create goes ahead with `current`, never `pending`, and the
    result tells the operator to finish the rotation. An existing account with a
    staged `pending` gets its roles only."""
    seed(estate, "appdb-alpha", current=CURRENT, pending=PENDING)
    seed(estate, "appdb-beta", current=CURRENT, pending=PENDING)
    estate["sessions"]["appdb-beta"] = ProvisionSession(
        "appdb-beta", accounts={ACCOUNT: converged(roles=())}
    )

    result = apply(write_config, json_out=True)

    loaded = document(result)
    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert estate["sessions"]["appdb-alpha"].created == [(ACCOUNT, CURRENT)]
    beta = estate["sessions"]["appdb-beta"]
    assert beta.created == []
    assert [a.kind for a in beta.applied] == [ActionKind.GRANT, ActionKind.DEFAULT_ROLE]
    alpha_row = next(row for row in loaded["results"] if row["target"] == "appdb-alpha")
    assert any("creds apply" in one["message"] for one in alpha_row["warnings"])
    beta_row = next(row for row in loaded["results"] if row["target"] == "appdb-beta")
    assert "warnings" not in beta_row
    assert PENDING not in result.output


def test_never_writes_vault(write_config: WriteConfig, estate: dict[str, Any]) -> None:
    seed(estate, "appdb-alpha", current=CURRENT, pending=PENDING)
    seed(estate, "appdb-beta", current=CURRENT)
    estate["seeding"]["on"] = False

    result = apply(write_config)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert estate["writes"]["count"] == 0


# ------------------------------------------------------- plan-time refusals ---


def test_refuses_missing_role_on_any_target_changes_nothing(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """Review Focus 4: a role missing on the second target refuses the whole
    run, so the first target, which has everything, is not changed either."""
    seed(estate, "appdb-alpha", current=CURRENT)
    seed(estate, "appdb-beta", current=CURRENT)
    only(estate, "appdb-alpha")
    estate["sessions"]["appdb-beta"] = ProvisionSession("appdb-beta", lacks=("role ACME_APP_ROLE",))

    result = apply(write_config, json_out=True)

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    loaded = document(result)
    assert "appdb-beta" in loaded["error"]["message"]
    assert "role ACME_APP_ROLE" in loaded["error"]["message"]
    assert changed_on(estate, ["appdb-alpha", "appdb-beta"]) == []
    assert all(session.closed for session in estate["sessions"].values())


def test_refuses_an_ambiguous_role(write_config: WriteConfig, estate: dict[str, Any]) -> None:
    """`AMBIGUOUS_ROLE` from the planner refuses the run at plan time."""
    seed(estate, "appdb-alpha", current=CURRENT)
    held = (RoleGrantState("ACME_APP_ROLE", True), RoleGrantState("acme_app_role", True))
    estate["sessions"]["appdb-alpha"] = ProvisionSession(
        "appdb-alpha", accounts={ACCOUNT: converged(roles=held)}
    )

    result = apply(write_config, "--target", "appdb-alpha")

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    assert "AMBIGUOUS_ROLE" in message(result)
    assert estate["sessions"]["appdb-alpha"].changes == []


@pytest.mark.parametrize(
    ("observed", "code"),
    [
        (
            converged(roles=(RoleGrantState("acme_app_role", False),), default_role_step=False),
            "NOT_INHERITED",
        ),
        (converged(default_role_step=False, noinherit=True), "NOINHERIT"),
    ],
)
def test_refuses_a_declared_role_not_in_effect_without_default_roles(
    write_config: WriteConfig, estate: dict[str, Any], observed: Observed, code: str
) -> None:
    """On a product without default roles (PostgreSQL), a declared role that
    is held but not inherited, or an account with `NOINHERIT`, refuses the run
    at plan time: nothing the run may do puts the role in effect (UC-4 §7.2)."""
    seed(estate, "appdb-alpha", current=CURRENT)
    estate["sessions"]["appdb-alpha"] = ProvisionSession(
        "appdb-alpha", accounts={ACCOUNT: replace(observed, spelling_exact=False)}
    )

    result = apply(write_config, "--target", "appdb-alpha")

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    assert code in message(result)
    assert estate["sessions"]["appdb-alpha"].changes == []


PREDICATE = (
    CONFIG
    + """personal_accounts:
  - role: acme_hand_role
    roles: [acme_read_role]
"""
)


def test_refuses_an_account_two_rules_with_roles_admit(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """A `role:` rule with roles that admits the application's account on a
    target refuses the run: the plan cannot tell which rule's roles it means."""
    seed(estate, "appdb-alpha", current=CURRENT)
    estate["sessions"]["appdb-alpha"] = ProvisionSession(
        "appdb-alpha", accounts={ACCOUNT: converged()}, matching=("ACME_APP_USER",)
    )

    result = apply(
        write_config, "--application", "acme", "--target", "appdb-alpha", config=PREDICATE
    )

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    assert "more than one" in message(result)
    assert estate["sessions"]["appdb-alpha"].changes == []


def test_a_personal_user_apply_entry_needs_the_account_named(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §4: a selection with a personal entry names its one account with
    `--account`. Refused from the config alone, exit 2, naming the entry."""
    result = apply(write_config, config=PREDICATE)

    assert result.exit_code == ExitCode.USAGE, result.output
    assert "--account" in result.output
    assert "acme_hand_role" in result.output
    assert estate["opened"] == []


def test_refuses_service_account_as_run_as(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    config = CONFIG.replace("username: dba_alpha", "username: c##sopuli_svc")

    result = apply(write_config, config=config, json_out=True)

    assert exit_of(result) == ExitCode.ABORTED, result.output
    assert document(result)["error"]["code"] == "SOPULI-20010"
    assert estate["opened"] == []


#: A PostgreSQL target, bound by an application with no roles, which loads:
#: `roles` is refused on a binding of another product (UC-4 §3).
POSTGRES = (
    CONFIG.replace(
        "applications:",
        """  - name: pg-gamma
    type: postgresql
    dsn: pg-gamma.example.com:5432
    postgres: { database: acme }
    labels: { product: postgresql }
    admin: { username: sopuli_svc, auth: { method: env } }
applications:""",
    )
    .replace("    dsn: db-alpha", "    labels: { product: oracle }\n    dsn: db-alpha")
    .replace("    dsn: db-beta", "    labels: { product: oracle }\n    dsn: db-beta")
    .replace(
        "    roles: [acme_app_role]\n",
        "    roles: [acme_app_role]\n    targets: { match: { product: oracle } }\n",
    )
    + """  - name: acme-reports
    accounts: [acme_report_user]
    targets: { match: { product: postgresql } }
    secret_template: "vault-dev:apps/acme/{target}#DB_CREDENTIALS/{account}"
"""
)


MYSQL = (
    POSTGRES.replace("pg-gamma.example.com:5432", "my-gamma.example.com:3306")
    .replace("    type: postgresql\n", "    type: mysql\n")
    .replace("    postgres: { database: acme }\n", "")
    .replace("product: postgresql", "product: mysql")
    .replace("name: pg-gamma", "name: my-gamma")
    .replace("[acme_report_user]", "['acme_report_user@%']")
)


MSSQL = (
    MYSQL.replace("    type: mysql\n", "    type: mssql\n")
    .replace("my-gamma.example.com:3306", "ms-gamma.example.com:1433")
    .replace("['acme_report_user@%']", "[acme_report_user]")
)


#: The SQL Server entry declares a role, its databases and its flags (#1794).
MSSQL_ROLES = MSSQL.replace(
    "    accounts: [acme_report_user]\n",
    "    accounts: [acme_report_user]\n    roles: [acme_read_role]\n"
    "    mssql: { databases: [acme, acme_hist], check_expiration: true }\n",
)


def test_a_sql_server_login_is_read_checked_and_created_with_its_databases(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §7.5: the read, the plan's check and the create each see
    `mssql.databases`, and the create the declared flags (#1790, S-B)."""
    estate["store"].write(
        "apps/acme/my-gamma", {"DB_CREDENTIALS": {"acme_report_user": CURRENT}}, cas=0
    )
    session = ProvisionSession("my-gamma")
    session.capabilities = frozenset({ACCOUNT_CREATION, ROLE_ADMIN})
    estate["sessions"]["my-gamma"] = session

    result = apply(write_config, "--target", "my-gamma", config=MSSQL_ROLES)

    assert exit_of(result) == ExitCode.SUCCESS, result.output
    assert session.observed_databases[0] == ("acme", "acme_hist")
    checked = [one for one in session.checked_desired if one is not None]
    assert checked[0].databases == ("acme", "acme_hist")
    # A role is keyed by each listed database, as the planner expects, in the
    # config's spelling (#1784).
    assert checked[0].roles == frozenset({"acme.acme_read_role", "acme_hist.acme_read_role"})
    (created,) = session.created_desired
    assert (created.check_policy, created.check_expiration) == (True, True)
    assert session.created == [("acme_report_user", CURRENT)]


def _mssql_login(estate: dict[str, Any], record: Any = None) -> ProvisionSession:
    """``acme_report_user`` on my-gamma as `MSSQL_ROLES` declares it, but
    with both flags off, and its document, holding ``record`` as UC-1's
    `policy_flags` record for the target where it is given."""
    body: dict[str, Any] = {"DB_CREDENTIALS": {"acme_report_user": CURRENT}}
    if record is not None:
        body["policy_flags"] = {"acme_report_user": {"my-gamma": record}}
    estate["store"].write("apps/acme/my-gamma", body, cas=0)
    login = converged(
        roles=(
            RoleGrantState("acme.ACME_READ_ROLE", True),
            RoleGrantState("acme_hist.ACME_READ_ROLE", True),
        ),
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        maintained_roles=frozenset(),
        profile=None,
        default_role_step=False,
        spelling_exact=False,
        users=frozenset({"ACME", "ACME_HIST"}),
        check_policy=False,
        check_expiration=False,
    )
    session = ProvisionSession("my-gamma", accounts={"acme_report_user": login})
    # SQL Server's driver names ALTER ANY LOGIN itself (UC-4 §7.5).
    session.capabilities = frozenset({ACCOUNT_CREATION, ROLE_ADMIN})
    estate["sessions"]["my-gamma"] = session
    return session


FLAGS_STEP = Action(
    ActionKind.ATTRIBUTE, "policy_flags", "CHECK_POLICY = ON, CHECK_EXPIRATION = ON"
)


def test_a_sql_server_logins_other_flags_are_set_to_the_declared_ones(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    session = _mssql_login(estate)

    result = apply(write_config, "--target", "my-gamma", config=MSSQL_ROLES, json_out=True)

    assert exit_of(result) == ExitCode.SUCCESS, result.output
    assert session.applied == [FLAGS_STEP]
    # The plan-time check is told, so SQL Server names ALTER ANY LOGIN.
    assert session.checked_attributes == [frozenset({"policy_flags"})]
    (row,) = document(result)["results"]
    assert row["actions"] == [
        {
            "kind": "attribute",
            "applied": True,
            "detail": "set policy_flags to CHECK_POLICY = ON, CHECK_EXPIRATION = ON",
        }
    ]


def test_a_sql_server_logins_flags_wait_while_the_vault_records_them(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """A `creds apply` turned the policy off for a password change and sets
    the recorded flags back itself (UC-4 §7.5)."""
    session = _mssql_login(estate, {"check_policy": True, "check_expiration": False})

    result = apply(write_config, "--target", "my-gamma", config=MSSQL_ROLES, json_out=True)

    assert exit_of(result) == ExitCode.SUCCESS, result.output
    assert session.applied == []
    # Held before the plan-time check, so no right is asked for the step.
    assert session.checked_attributes == [frozenset()]
    (row,) = document(result)["results"]
    assert (row["state"], row["changed"], row["actions"]) == ("IN_SYNC", False, [])
    assert row["provision_findings"] == [{"code": "POLICY_FLAGS_HELD", "subject": "policy_flags"}]
    assert estate["writes"]["count"] == 0


def test_a_sql_server_login_with_must_change_pending_keeps_its_flags(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """Reported, not refused (#1790, Q2)."""
    session = _mssql_login(estate)
    held = session.accounts["ACME_REPORT_USER"]
    session.accounts["ACME_REPORT_USER"] = replace(
        held, check_policy=True, check_expiration=True, must_change=True
    )

    result = apply(
        write_config,
        "--target",
        "my-gamma",
        config=MSSQL.replace(
            "    accounts: [acme_report_user]\n",
            "    accounts: [acme_report_user]\n    roles: [acme_read_role]\n"
            "    mssql: { databases: [acme, acme_hist] }\n",
        ),
        json_out=True,
    )

    assert exit_of(result) == ExitCode.SUCCESS, result.output
    assert session.applied == []
    (row,) = document(result)["results"]
    assert row["provision_findings"] == [{"code": "MUST_CHANGE_PENDING", "subject": "policy_flags"}]
    assert "MUST_CHANGE is pending" in user_apply_view.found(
        Finding("MUST_CHANGE_PENDING", "policy_flags")
    )


def test_a_shared_document_is_read_once_for_every_login_whose_flags_differ(
    write_config: WriteConfig, estate: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two logins in one document, each with its flags off: one read."""
    record = {"check_policy": True, "check_expiration": False}
    session = _mssql_login(estate)
    session.accounts["ACME_AUDIT_USER"] = session.accounts["ACME_REPORT_USER"]
    store = estate["store"]
    body = {
        "DB_CREDENTIALS": {"acme_report_user": CURRENT, "acme_audit_user": CURRENT},
        "policy_flags": {
            "acme_report_user": {"my-gamma": record},
            "acme_audit_user": {"my-gamma": record},
        },
    }
    store.write("apps/acme/my-gamma", body, cas=1)
    reads: list[str] = []
    real_read = store.read

    def read(path: str, **kw: Any) -> Any:
        reads.append(path)
        return real_read(path, **kw)

    monkeypatch.setattr(store, "read", read)
    config = MSSQL_ROLES.replace("[acme_report_user]", "[acme_report_user, acme_audit_user]")

    result = apply(write_config, "--target", "my-gamma", config=config, json_out=True)

    assert exit_of(result) == ExitCode.SUCCESS, result.output
    assert reads == ["apps/acme/my-gamma"]
    rows = document(result)["results"]
    assert [row["provision_findings"][0]["code"] for row in rows] == ["POLICY_FLAGS_HELD"] * 2


def test_a_policy_flags_record_of_the_wrong_shape_refuses_the_run(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """It may be the only copy of the login's flags, so nothing guesses at
    it, and nothing changes."""
    session = _mssql_login(estate, {"check_policy": "true", "check_expiration": False})

    result = apply(write_config, "--target", "my-gamma", config=MSSQL_ROLES)

    assert exit_of(result) == ExitCode.FAILURE, result.output
    assert "record of the policy flags" in message(result)
    assert session.changes == []


def test_refuses_a_target_whose_driver_lacks_user_apply(
    write_config: WriteConfig, estate: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A selected target of a product `user apply` is not built on refuses the
    whole run, exit 5, before anything connects (UC-4 §4). Every product has
    it now, so SQL Server's driver is made to lack it."""
    seed(estate, "appdb-alpha", current=CURRENT)
    driver = registry.DRIVERS["mssql"]
    assert driver.commands is not None
    monkeypatch.setitem(
        registry.DRIVERS,
        "mssql",
        replace(driver, commands=driver.commands - {user_apply.COMMAND}),
    )

    result = apply(write_config, config=MSSQL, json_out=True)

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    assert document(result)["error"]["code"] == "SOPULI-20006"
    assert estate["opened"] == []


#: The MariaDB entry declares a role, named alone, and the plugin (#1788).
MARIADB_ROLES = (
    MYSQL.replace("    type: mysql\n", "    type: mariadb\n")
    .replace("product: mysql", "product: mariadb")
    .replace("name: my-gamma", "name: maria-gamma")
    .replace(
        "    accounts: ['acme_report_user@%']\n",
        "    accounts: ['acme_report_user@%']\n    roles: [acme_read_role]\n"
        "    mariadb: { plugin: ed25519 }\n",
    )
)


MARIADB_ACCOUNT = "acme_report_user@%"


def mariadb_account(*, plugin: str) -> Observed:
    """``acme_report_user@%`` holding ``acme_read_role`` as its default role,
    as the MariaDB driver reads it."""
    return Observed(
        exists=True,
        roles=(RoleGrantState("acme_read_role", True),),
        direct_privileges=(),
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        owns_segments=False,
        maintained_roles=frozenset({"PUBLIC"}),
        profile=None,
        spelling_exact=False,
        grants_default=False,
        plugin=plugin,
    )


def test_a_mariadb_create_is_given_the_entrys_plugin(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §7.4: the plan's check and the create both see `mariadb.plugin`,
    which the driver names in `CREATE USER … IDENTIFIED VIA`."""
    estate["store"].write(
        "apps/acme/maria-gamma", {"DB_CREDENTIALS": {MARIADB_ACCOUNT: CURRENT}}, cas=0
    )
    session = ProvisionSession("maria-gamma")
    session.capabilities = frozenset({ACCOUNT_CREATION, ROLE_ADMIN})
    session.after_create = replace(mariadb_account(plugin="ed25519"), roles=())
    estate["sessions"]["maria-gamma"] = session

    result = apply(write_config, "--target", "maria-gamma", config=MARIADB_ROLES)

    assert exit_of(result) == ExitCode.SUCCESS, result.output
    assert [one.plugin for one in session.checked_desired if one is not None] == ["ed25519"]
    assert session.created_desired[0].plugin == "ed25519"
    assert session.created == [(MARIADB_ACCOUNT, CURRENT)]


def test_a_mariadb_account_on_another_plugin_is_reported_not_changed(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """A new plugin needs a new password, which `user apply` never sets on an
    existing account (#1785, R-C): the account converges, and the finding
    names its plugin."""
    session = ProvisionSession(
        "maria-gamma",
        accounts={MARIADB_ACCOUNT: mariadb_account(plugin="mysql_native_password")},
    )
    session.capabilities = frozenset({ACCOUNT_CREATION, ROLE_ADMIN})
    estate["sessions"]["maria-gamma"] = session

    result = apply(write_config, "--target", "maria-gamma", config=MARIADB_ROLES, json_out=True)

    assert exit_of(result) == ExitCode.SUCCESS, result.output
    (row,) = document(result)["results"]
    assert row["changed"] is False
    assert row["provision_findings"] == [
        {"code": "PLUGIN_NOT_CHANGED", "subject": "mysql_native_password"}
    ]
    assert session.changes == []


#: The PostgreSQL entry declares roles, so `user apply` acts on it (#1763).
POSTGRES_ROLES = POSTGRES.replace(
    "    accounts: [acme_report_user]\n",
    "    accounts: [acme_report_user]\n    roles: [acme_read_role]\n",
)


def test_a_postgresql_create_names_createrole(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §7.2: `user apply` runs on PostgreSQL, and a run-as role that
    cannot create an account is refused at plan time naming `CREATEROLE`
    once, as the driver's check words it, and not Oracle's `CREATE USER`."""
    for target in ("appdb-alpha", "appdb-beta", "pg-gamma"):
        seed(estate, target, current=CURRENT)
    # What the PostgreSQL driver's check gives for a create and a grant
    # without CREATEROLE (`driver/postgres/provisioning.py`).
    session = ProvisionSession("pg-gamma", lacks=("the run-as role: no CREATEROLE (UC-4 §7.2)",))
    session.capabilities = frozenset({ROLE_ADMIN})
    estate["sessions"]["pg-gamma"] = session

    result = apply(write_config, "--target", "pg-gamma", config=POSTGRES_ROLES)

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    said = message(result)
    assert said.count("CREATEROLE") == 1
    assert "pg-gamma: acme_report_user: the run-as role: no CREATEROLE" in said
    assert "CREATE USER" not in said


def test_a_profile_on_postgresql_is_refused_for_an_existing_account(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """A cluster has no profiles, so a policy's `account.profile` refuses the
    run at plan time, exit 5, even for an account that exists, where the plan
    has no profile step (UC-4 §7.2)."""
    seed(estate, "pg-gamma", current=CURRENT)
    session = ProvisionSession(
        "pg-gamma", accounts={"acme_report_user": converged(roles=(), profile=None)}
    )
    session.capabilities = frozenset({ACCOUNT_CREATION, ROLE_ADMIN})
    estate["sessions"]["pg-gamma"] = session
    config = POSTGRES_ROLES.replace(
        "    roles: [acme_read_role]\n", "    roles: [acme_read_role]\n    policy: app-standard\n"
    )

    result = apply(write_config, "--target", "pg-gamma", config=config)

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    said = message(result)
    assert "pg-gamma: acme_report_user: profile acme_app_prof: the product has no profiles" in said
    assert said.count("acme_app_prof") == 1
    assert session.applied == []


class ClusterSession(ProvisionSession):
    """A session that names the cluster it reached, as PostgreSQL's does."""

    identity_caveat: str | None = None
    identity_kind = "PostgreSQL cluster"
    identity_key = "system_identifier"
    identity_hint = "declare each cluster once"

    def cluster_identity(self) -> str | None:
        return "7000000000000000001"


#: A second target, `pg-delta`, on the cluster `pg-gamma` reaches.
TWO_ON_ONE_CLUSTER = POSTGRES_ROLES.replace(
    "applications:",
    """  - name: pg-delta
    type: postgresql
    dsn: pg-delta.example.com:5432
    postgres: { database: acme }
    labels: { product: postgresql }
    admin: { username: sopuli_svc, auth: { method: env } }
applications:""",
    1,
)


class SuperuserSession(ProvisionSession):
    """A PostgreSQL session whose run-as role is a superuser: its scope is
    refused, as the driver's is (`driver/postgres/scope.py`)."""

    def scope(self) -> Scope:
        raise SuperuserError("pg-gamma", "postgres")


def test_a_superuser_run_as_is_refused_naming_run_as(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """`SOPULI-20007`, exit 9, before any account is read. The hint names
    `run_as:` and `--as`, which choose the account `user apply` connects as,
    and not the target's admin (#1770)."""
    seed(estate, "pg-gamma", current=CURRENT)
    session = SuperuserSession("pg-gamma")
    estate["sessions"]["pg-gamma"] = session

    result = apply(write_config, "--target", "pg-gamma", config=POSTGRES_ROLES, json_out=True)

    assert exit_of(result) == ExitCode.CONFIG_INVALID, result.output
    error = document(result)["error"]
    assert error["code"] == "SOPULI-20007"
    assert "`run_as:`" in error["hint"]
    assert "`--as`" in error["hint"]
    assert "point the target's admin" not in error["hint"]
    assert not session.observed


def test_two_targets_on_one_cluster_are_refused(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """A role belongs to the whole cluster, so two targets on one are refused,
    `SOPULI-20008`, before any account is read or changed (UC-4 §7.2)."""
    for target in ("pg-gamma", "pg-delta"):
        seed(estate, target, current=CURRENT)
        estate["sessions"][target] = ClusterSession(target)

    result = apply(
        write_config,
        "--target",
        "pg-gamma",
        "--target",
        "pg-delta",
        config=TWO_ON_ONE_CLUSTER,
        json_out=True,
    )

    assert document(result)["error"]["code"] == "SOPULI-20008", result.output
    assert changed_on(estate, ["pg-gamma", "pg-delta"]) == []
    assert all(not estate["sessions"][t].observed for t in ("pg-gamma", "pg-delta"))


def test_an_existing_account_is_checked_by_its_name(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """The check is told an existing account's name, which PostgreSQL's driver
    needs to refuse a group role of that name (UC-4 §7.2)."""
    seed(estate, "pg-gamma", current=CURRENT)
    session = ProvisionSession("pg-gamma", accounts={"acme_report_user": converged(roles=())})
    estate["sessions"]["pg-gamma"] = session

    result = apply(write_config, "--target", "pg-gamma", config=POSTGRES_ROLES)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert session.checked_accounts == ["acme_report_user"]


# -------------------------------------------------------------------- MySQL ---

#: The MySQL entry declares a role, named with its host (#1776).
MYSQL_ROLES = MYSQL.replace(
    "    accounts: ['acme_report_user@%']\n",
    "    accounts: ['acme_report_user@%']\n    roles: ['acme_read_role@%']\n",
)

MYSQL_ACCOUNT = "acme_report_user@%"


def mysql_account(*, default: bool) -> Observed:
    """``acme_report_user@%`` holding ``acme_read_role@%``, as the MySQL
    driver reads it: no attributes, and a role is not default unless set."""
    return Observed(
        exists=True,
        roles=(RoleGrantState("acme_read_role@%", default),),
        direct_privileges=(),
        default_tablespace=None,
        temporary_tablespace=None,
        quotas=(),
        owns_segments=False,
        maintained_roles=frozenset(),
        profile=None,
        spelling_exact=False,
        grants_default=False,
    )


def test_a_mysql_create_names_create_user_once(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §7.3: the MySQL driver names `CREATE USER` for a create and its
    grant, so the verb does not name it again."""
    seed(estate, "my-gamma", current=CURRENT)
    # What the MySQL driver's check gives without CREATE USER
    # (`driver/mysql/provisioning.py`).
    session = ProvisionSession(
        "my-gamma", lacks=("the run-as account: no CREATE USER (UC-4 §7.3)",)
    )
    session.capabilities = frozenset({ROLE_ADMIN})
    estate["sessions"]["my-gamma"] = session

    result = apply(write_config, "--target", "my-gamma", config=MYSQL_ROLES)

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    said = message(result)
    assert said.count("CREATE USER") == 1
    assert f"my-gamma: {MYSQL_ACCOUNT}: the run-as account: no CREATE USER" in said
    assert session.created == []


def test_a_mysql_default_role_alone_names_create_user_not_alter_user(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """The account holds the role, not as a default: the plan's one step is
    `SET DEFAULT ROLE`, which on another account needs `CREATE USER`. With no
    grant, the driver names nothing, so the verb names it, in MySQL's words."""
    seed(estate, "my-gamma", current=CURRENT)
    session = ProvisionSession("my-gamma", accounts={MYSQL_ACCOUNT: mysql_account(default=False)})
    session.capabilities = frozenset({ROLE_ADMIN})
    estate["sessions"]["my-gamma"] = session

    result = apply(write_config, "--target", "my-gamma", config=MYSQL_ROLES)

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    said = message(result)
    assert f"my-gamma: {MYSQL_ACCOUNT}: privilege CREATE USER" in said
    assert "ALTER USER" not in said
    assert session.applied == []


def test_the_check_is_given_the_accounts_declared_on_its_target(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """On MySQL a create is refused where the user exists at a host the config
    does not declare on that target (UC-4 §7.3), so the check is given every
    account declared there, and none declared only elsewhere."""
    seed(estate, "my-gamma", current=CURRENT)
    session = ProvisionSession("my-gamma", accounts={MYSQL_ACCOUNT: mysql_account(default=True)})
    estate["sessions"]["my-gamma"] = session

    result = apply(write_config, "--target", "my-gamma", config=MYSQL_ROLES)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert session.checked_declared == [frozenset({MYSQL_ACCOUNT})]


class SystemUserSession(ProvisionSession):
    """A MySQL session whose run-as account can use SYSTEM_USER: its scope is
    refused, as the driver's is (`driver/mysql/scope.py`)."""

    def scope(self) -> Scope:
        raise SystemUserError("my-gamma")


def test_a_system_user_run_as_is_refused_naming_run_as(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """`SOPULI-20007`, exit 9, before any account is read. The hint names
    `run_as:` and `--as`, and keeps why: SYSTEM_USER reaches root (#1770)."""
    seed(estate, "my-gamma", current=CURRENT)
    session = SystemUserSession("my-gamma")
    estate["sessions"]["my-gamma"] = session

    result = apply(write_config, "--target", "my-gamma", config=MYSQL_ROLES, json_out=True)

    assert exit_of(result) == ExitCode.CONFIG_INVALID, result.output
    error = document(result)["error"]
    assert error["code"] == "SOPULI-20007"
    assert "`run_as:`" in error["hint"]
    assert "`--as`" in error["hint"]
    assert "root's password" in error["hint"]
    assert "point the target's admin" not in error["hint"]
    assert not session.observed


class ServerSession(ProvisionSession):
    """A session that names the server it reached, as MySQL's does."""

    identity_caveat: str | None = None
    identity_kind = "MySQL server"
    identity_key = "server_uuid"
    identity_hint = "declare each server once"

    def cluster_identity(self) -> str | None:
        return "3e11fa47-71ca-11e1-9e33-c80aa9429562"


def test_two_targets_on_one_mysql_server_are_refused(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """An account belongs to the whole server, so two targets on one are
    refused, `SOPULI-20008`, before any account is read or changed."""
    config = MYSQL_ROLES.replace(
        "applications:",
        """  - name: my-delta
    type: mysql
    dsn: my-delta.example.com:3306
    labels: { product: mysql }
    admin: { username: sopuli_svc, auth: { method: env } }
applications:""",
        1,
    )
    for target in ("my-gamma", "my-delta"):
        seed(estate, target, current=CURRENT)
        estate["sessions"][target] = ServerSession(target)

    result = apply(
        write_config, "--target", "my-gamma", "--target", "my-delta", config=config, json_out=True
    )

    assert document(result)["error"]["code"] == "SOPULI-20008", result.output
    assert changed_on(estate, ["my-gamma", "my-delta"]) == []
    assert all(not estate["sessions"][t].observed for t in ("my-gamma", "my-delta"))


# ---------------------------------------------------- converging, previewing ---


def test_second_run_changed_false_no_audit_record(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """Invariant 9: the second run finds the account set up, issues nothing,
    and reports `changed: false` on every result."""
    seed(estate, "appdb-alpha", current=CURRENT)
    seed(estate, "appdb-beta", current=CURRENT)

    first = apply(write_config, json_out=True)
    assert first.exit_code == ExitCode.SUCCESS, first.output
    before = len(changed_on(estate, ["appdb-alpha", "appdb-beta"]))

    second = apply(write_config, json_out=True)

    loaded = document(second)
    assert second.exit_code == ExitCode.SUCCESS, second.output
    assert len(changed_on(estate, ["appdb-alpha", "appdb-beta"])) == before
    assert [(row["state"], row["changed"]) for row in loaded["results"]] == [
        ("IN_SYNC", False),
        ("IN_SYNC", False),
    ]
    assert loaded["summary"]["changed"] == 0


def test_a_grant_that_fails_after_the_create_names_the_role_and_exits_4(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §6: the account exists with fewer roles than declared, the result
    says which role was not granted, and the other target goes on."""
    seed(estate, "appdb-alpha", current=CURRENT)
    seed(estate, "appdb-beta", current=CURRENT)
    estate["sessions"]["appdb-alpha"] = ProvisionSession(
        "appdb-alpha",
        grant_error=DriverError("ORA-01031: insufficient privileges", code="ORA-01031"),
    )

    result = apply(write_config, json_out=True)

    loaded = document(result)
    assert result.exit_code == ExitCode.PARTIAL, result.output
    alpha, beta = loaded["results"]
    assert (alpha["state"], alpha["changed"]) == ("ERROR", True)
    assert [(a["kind"], a["applied"]) for a in alpha["actions"]] == [
        ("create", True),
        ("grant", False),
    ]
    assert alpha["error"]["code"] == "ORA-01031"
    assert beta["state"] == "CREATED"


def test_dry_run_connects_plans_changes_nothing(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """Invariant 8. The preview reads each account and plans; a default-role
    step on an existing account shows as depending on the grant."""
    seed(estate, "appdb-alpha", current=CURRENT)
    estate["sessions"]["appdb-beta"] = ProvisionSession(
        "appdb-beta", accounts={ACCOUNT: converged(roles=())}
    )

    result = apply(write_config, "--dry-run")

    text = click.unstyle(result.output)
    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert sorted(estate["opened"]) == ["appdb-alpha", "appdb-beta"]
    assert estate["sessions"]["appdb-alpha"].observed == [ACCOUNT]
    assert changed_on(estate, ["appdb-alpha", "appdb-beta"]) == []
    assert "create the account with the vault's `current`" in text
    assert "if the grant leaves a declared role out" in text


def test_run_document_validates_1_112(write_config: WriteConfig, estate: dict[str, Any]) -> None:
    seed(estate, "appdb-alpha", current=CURRENT)
    estate["sessions"]["appdb-beta"] = ProvisionSession(
        "appdb-beta",
        accounts={
            ACCOUNT: converged(
                roles=(
                    RoleGrantState("ACME_APP_ROLE", True),
                    RoleGrantState("ACME_HAND_ROLE", True),
                ),
                direct_privileges=("CREATE SESSION",),
            )
        },
    )

    result = apply(write_config, json_out=True)

    loaded = document(result)
    assert loaded["schema_version"] == "1.118"
    assert loaded["command"] == "user.apply"
    beta = next(row for row in loaded["results"] if row["target"] == "appdb-beta")
    assert beta["provision_findings"] == [
        {"code": "EXTRA_ROLE", "subject": "ACME_HAND_ROLE"},
        {"code": "DIRECT_PRIVILEGE", "subject": "CREATE SESSION"},
    ]


def test_the_intent_is_the_steps_planned_for_each_account(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """The plan's INTENT says what the run will do to each account, and `none`
    for one that matches the config."""
    seed(estate, "appdb-alpha", current=CURRENT)
    estate["sessions"]["appdb-beta"] = ProvisionSession(
        "appdb-beta", accounts={ACCOUNT: converged()}
    )

    result = apply(write_config, "--dry-run", json_out=True)

    units = {unit["target"]: unit["intent"] for unit in document(result)["plan"]["units"]}
    assert units == {"appdb-alpha": ["create", "grant"], "appdb-beta": ["none"]}


# ------------------------------------------------------- unreachable, login ---


def unreachable() -> DriverError:
    return DriverError("ORA-12541: Cannot connect. No listener", code="ORA-12541")


def test_an_unreachable_target_refuses_a_real_run(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §6: a real run changes nothing anywhere when a selected target
    cannot be reached, as `sql run --write` does."""
    seed(estate, "appdb-alpha", current=CURRENT)
    only(estate, "appdb-alpha")
    estate["refuse"]["appdb-beta"] = unreachable()

    result = apply(write_config, json_out=True)

    assert exit_of(result) == ExitCode.ABORTED, result.output
    assert "appdb-beta" in document(result)["error"]["message"]
    assert estate["sessions"]["appdb-alpha"].changes == []
    assert estate["sessions"]["appdb-alpha"].closed


def test_a_dry_run_reports_an_unreachable_target_and_plans_the_others(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    seed(estate, "appdb-alpha", current=CURRENT)
    estate["refuse"]["appdb-beta"] = unreachable()

    result = apply(write_config, "--dry-run", json_out=True)

    loaded = document(result)
    assert result.exit_code == ExitCode.PARTIAL, result.output
    assert [(row["target"], row["state"]) for row in loaded["results"]] == [
        ("appdb-alpha", "ACCOUNT_MISSING"),
        ("appdb-beta", "ERROR"),
    ]
    assert loaded["results"][1]["error"]["code"] == "ORA-12541"


def test_a_refused_run_as_login_stops_the_run_with_exit_6(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    seed(estate, "appdb-alpha", current=CURRENT)
    only(estate, "appdb-alpha")
    estate["refuse"]["appdb-beta"] = AuthenticationError(
        "ORA-01017: invalid credential or not authorized; logon denied", code="ORA-01017"
    )

    result = apply(write_config, "--dry-run")

    assert exit_of(result) == ExitCode.AUTH_FAILURE, result.output
    assert estate["sessions"]["appdb-alpha"].changes == []
    assert estate["sessions"]["appdb-alpha"].observed == []


# ------------------------------------------------------------- the gates ---


def test_readonly_refuses_before_anything_connects(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    config = CONFIG.replace("defaults:\n", "defaults:\n  safety: { readonly: true }\n")

    result = apply(write_config, "--dry-run", config=config)

    assert exit_of(result) == ExitCode.ABORTED, result.output
    assert estate["opened"] == []


def test_max_targets_refuses_before_anything_connects(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    config = CONFIG.replace("defaults:\n", "defaults:\n  safety: { max_targets: 1 }\n")

    result = apply(write_config, config=config)

    assert exit_of(result) == ExitCode.ABORTED, result.output
    assert "max_targets" in message(result)
    assert estate["opened"] == []


# ------------------------------------------------ guardrails, interrupts ---


def test_an_account_the_guardrails_turn_away_is_skipped(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §4: the guardrails apply to an existing account and nothing
    waives them. The account is SKIPPED, and is not counted as set up."""
    estate["sessions"]["appdb-alpha"] = ProvisionSession(
        "appdb-alpha", accounts={ACCOUNT: converged(roles=())}, vendor_maintained=True
    )

    text = apply(write_config, "--target", "appdb-alpha")
    loaded = document(apply(write_config, "--target", "appdb-alpha", json_out=True))

    assert exit_of(text) == ExitCode.FAILURE, text.output
    assert "turned away:" in click.unstyle(text.stdout)
    (row,) = loaded["results"]
    assert (row["state"], row["changed"]) == ("SKIPPED", False)
    # `creds apply`'s shape: one `none` action, not applied, with the reason.
    (action,) = row["actions"]
    assert (action["kind"], action["applied"]) == ("none", False)
    assert action["detail"] == "the database reports this account as its own"
    assert loaded["exit_code"] == ExitCode.FAILURE
    assert estate["sessions"]["appdb-alpha"].changes == []


def test_an_interrupt_after_the_create_keeps_what_was_done(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """Ctrl-C after the first account's create: exit 8, and the document says
    the account was created and its grant was not done."""
    seed(estate, "appdb-alpha", current=CURRENT)
    estate["sessions"]["appdb-alpha"] = ProvisionSession(
        "appdb-alpha", grant_error=KeyboardInterrupt()
    )

    result = apply(write_config, "--target", "appdb-alpha", json_out=True)

    assert result.exit_code == ExitCode.ABORTED, result.output
    loaded = document(result)
    (row,) = loaded["results"]
    assert (row["state"], row["changed"]) == ("ERROR", True)
    assert [(a["kind"], a["applied"]) for a in row["actions"]] == [
        ("create", True),
        ("grant", False),
    ]
    assert loaded["summary"]["changed"] == 1
    assert estate["sessions"]["appdb-alpha"].created == [(ACCOUNT, CURRENT)]
    # The create sent a password, so the connection's encryption is still said.
    sent = [one for one in loaded["diagnostics"] if one.get("target") == "appdb-alpha"]
    assert any("a password was sent" in one["message"] for one in sent)


# --------------------------------------------------------- the review's ---


def test_an_existing_account_change_needs_alter_user(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """UC-4 §7.1: a default-role or attribute step on an existing account
    needs `ALTER USER`. A create does not, so the missing account's target
    is not named."""
    seed(estate, "appdb-alpha", current=CURRENT)
    for target, accounts in (("appdb-alpha", {}), ("appdb-beta", {ACCOUNT: converged(roles=())})):
        session = ProvisionSession(target, accounts=accounts)
        session.capabilities = frozenset({ACCOUNT_CREATION, ROLE_ADMIN})
        estate["sessions"][target] = session

    result = apply(write_config)

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    said = message(result)
    assert "appdb-beta: acme_app_user: privilege ALTER USER" in said
    assert "appdb-alpha" not in said
    assert changed_on(estate, ["appdb-alpha", "appdb-beta"]) == []


def test_a_predicate_that_cannot_be_resolved_refuses_naming_it(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """A `personal_accounts:` predicate that the target cannot resolve is a
    plan-time refusal that names it, not a failure part way."""
    seed(estate, "appdb-alpha", current=CURRENT)
    session = ProvisionSession("appdb-alpha")
    session.matching_error = UnsupportedCapabilityError(PROFILE_MANAGEMENT, target="appdb-alpha")
    estate["sessions"]["appdb-alpha"] = session

    result = apply(
        write_config, "--application", "acme", "--target", "appdb-alpha", config=PREDICATE
    )

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    said = message(result)
    assert "acme_hand_role" in said
    assert "profile_management" in said
    assert session.changes == []


def test_a_skipped_account_does_not_refuse_the_run(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """An account the guardrails turn away is changed in no way, so its
    ambiguous roles and a second entry's predicate refuse nothing."""
    held = (RoleGrantState("ACME_APP_ROLE", True), RoleGrantState("acme_app_role", True))
    estate["sessions"]["appdb-alpha"] = ProvisionSession(
        "appdb-alpha",
        accounts={ACCOUNT: converged(roles=held)},
        matching=("ACME_APP_USER",),
        vendor_maintained=True,
    )

    result = apply(
        write_config,
        "--application",
        "acme",
        "--target",
        "appdb-alpha",
        config=PREDICATE,
        json_out=True,
    )

    assert exit_of(result) == ExitCode.FAILURE, result.output
    assert [row["state"] for row in document(result)["results"]] == ["SKIPPED"]


def test_a_create_whose_grant_fails_still_says_run_creds_apply(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """SOPULI-W081 goes on every row whose create was issued."""
    seed(estate, "appdb-alpha", current=CURRENT, pending=PENDING)
    estate["sessions"]["appdb-alpha"] = ProvisionSession(
        "appdb-alpha",
        grant_error=DriverError("ORA-01031: insufficient privileges", code="ORA-01031"),
    )

    result = apply(write_config, "--target", "appdb-alpha", json_out=True)

    (row,) = document(result)["results"]
    assert row["state"] == "ERROR"
    assert [one["code"] for one in row["warnings"]] == ["SOPULI-W081"]


#: The predicate binds only `appdb-beta`, and `acme` only `appdb-alpha`.
SPLIT = (
    PREDICATE.replace("    dsn: db-alpha", "    labels: { tier: app }\n    dsn: db-alpha")
    .replace("    dsn: db-beta", "    labels: { tier: hr }\n    dsn: db-beta")
    .replace(
        "    roles: [acme_app_role]\n",
        "    roles: [acme_app_role]\n    targets: { match: { tier: app } }\n",
    )
    .replace(
        "  - role: acme_hand_role\n",
        "  - role: acme_hand_role\n    targets: { match: { tier: hr } }\n",
    )
)


def test_a_named_account_is_an_application_s_where_one_binds_it(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """With `--account`, the application creates its account where it binds
    it, and the run is the application's: the predicate's own target is not
    reached (#1749, second review)."""
    seed(estate, "appdb-alpha", current=CURRENT)

    everything = apply(write_config, config=SPLIT)
    named = apply(write_config, "--account", ACCOUNT, config=SPLIT, json_out=True)

    assert everything.exit_code == ExitCode.USAGE, everything.output
    assert named.exit_code == ExitCode.SUCCESS, named.output
    assert estate["sessions"]["appdb-alpha"].created == [(ACCOUNT, CURRENT)]
    states = {(row["target"], row["state"]) for row in document(named)["results"]}
    assert states == {("appdb-alpha", "CREATED")}
    assert "appdb-beta" not in estate["opened"]


def test_an_application_run_reaches_only_the_application_s_targets(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """A predicate entry on another selected target adds no target to an
    application run that selects by `--account`: that target's `readonly`
    refuses nothing, and it is not opened. (A predicate with `roles` binds
    Oracle targets only, so the other target is Oracle here.)"""
    seed(estate, "appdb-alpha", current=CURRENT)
    guarded = SPLIT.replace(
        "    labels: { tier: hr }\n", "    labels: { tier: hr }\n    safety: { readonly: true }\n"
    )

    result = apply(write_config, "--account", ACCOUNT, config=guarded, json_out=True)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    loaded = document(result)
    assert [row["target"] for row in loaded["results"]] == ["appdb-alpha"]
    assert [unit["target"] for unit in loaded["plan"]["units"]] == ["appdb-alpha"]
    assert estate["opened"] == ["appdb-alpha"]


@pytest.mark.usefixtures("terminal")
def test_the_plan_is_shown_before_a_run_as_password_is_asked_for(
    write_config: WriteConfig,
    estate: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invariant 8: with `auth: prompt`, the plan comes before the login that
    asks for the password (#1261)."""
    seed(estate, "appdb-alpha", current=CURRENT)
    events: list[str] = []
    monkeypatch.setattr("sopuli.cli._echo_err", lambda text, **_: events.append(text))
    opened = sopuli_cli._open_sql_session

    def login(target: Any, run: Any, config: Any, as_user: str | None) -> Any:
        events.append("login")
        return opened(target, run, config, as_user)

    monkeypatch.setattr("sopuli.cli._open_sql_session", login)
    config = CONFIG.replace("auth: { method: env, password_env: DBA_ALPHA_PW }", "auth: prompt")

    result = apply(write_config, "--target", "appdb-alpha", config=config)

    assert result.exit_code == ExitCode.SUCCESS, result.output
    assert events[0].startswith("Plan:"), events
    assert "login" in events[1:]
    # No question is asked, so stderr has the plan once.
    assert sum(1 for one in events if one.startswith("Plan:")) == 1, events


def test_a_refused_create_that_sent_the_password_says_how_it_crossed(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """A create the server refused after the statement crossed still sent the
    password, so SOPULI-W031 names the unencrypted connection."""
    seed(estate, "appdb-alpha", current=CURRENT)
    session = ProvisionSession("appdb-alpha")
    refused = DriverError("ORA-28003: password verification failed", code="ORA-28003")
    refused.password_sent = True
    session.create_error = refused
    estate["sessions"]["appdb-alpha"] = session

    result = apply(write_config, "--target", "appdb-alpha", json_out=True)

    loaded = document(result)
    (row,) = loaded["results"]
    assert (row["state"], row["changed"]) == ("ERROR", False)
    assert "outcome_unknown" not in row
    codes = [one.get("code") for one in loaded["diagnostics"]]
    assert "SOPULI-W031" in codes


def test_an_interrupt_during_the_create_says_it_may_have_run(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """Ctrl-C while the `CREATE USER` is out: the account may exist, so the
    row says the outcome is unknown, and SOPULI-W031 and SOPULI-W081 apply."""
    seed(estate, "appdb-alpha", current=CURRENT, pending=PENDING)
    session = ProvisionSession("appdb-alpha")
    session.create_error = KeyboardInterrupt()
    estate["sessions"]["appdb-alpha"] = session

    result = apply(write_config, "--target", "appdb-alpha", json_out=True)

    assert result.exit_code == ExitCode.ABORTED, result.output
    loaded = document(result)
    (row,) = loaded["results"]
    assert (row["state"], row["changed"], row["outcome_unknown"]) == ("ERROR", False, True)
    create, grant = row["actions"]
    assert (create["kind"], create["applied"]) == ("create", False)
    assert "may have run" in create["detail"]
    assert (grant["kind"], grant["applied"]) == ("grant", False)
    assert [one["code"] for one in row["warnings"]] == ["SOPULI-W081"]
    assert "SOPULI-W031" in [one.get("code") for one in loaded["diagnostics"]]


def test_a_role_named_like_the_account_refuses_at_plan_time(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """Oracle keeps users and roles in one namespace: an account to create
    whose name a role holds would fail with ORA-01920, so the run is refused
    at plan time, exit 5, naming the role, and nothing changes."""
    seed(estate, "appdb-alpha", current=CURRENT)
    session = ProvisionSession("appdb-alpha")
    session.role_names = frozenset({ACCOUNT.upper()})
    estate["sessions"]["appdb-alpha"] = session

    result = apply(write_config, "--target", "appdb-alpha")

    assert exit_of(result) == ExitCode.UNSUPPORTED_CAPABILITY, result.output
    assert "a role of that name exists" in message(result)
    assert session.changes == []


def test_a_dry_run_does_not_count_a_turned_away_account_as_a_change(
    write_config: WriteConfig, estate: dict[str, Any]
) -> None:
    """A row the guardrails turn away carries a `none` step, which changes
    nothing, so the preview's closing line does not count it."""
    estate["sessions"]["appdb-alpha"] = ProvisionSession(
        "appdb-alpha", accounts={ACCOUNT: converged(roles=())}, vendor_maintained=True
    )

    result = apply(write_config, "--target", "appdb-alpha", "--dry-run")

    assert "would change 0 of 1 accounts" in click.unstyle(result.output), result.output


def test_a_create_user_step_names_its_database() -> None:
    """SQL Server's step (UC-4 §4, step 2), as the plan and a done step say it."""
    from sopuli.user_apply import step_detail

    step = Action(ActionKind.CREATE_USER, "acme_hist", None)
    assert step_detail(step) == "create the login's user in database acme_hist"
    assert step_detail(step, done=True) == "created the login's user in database acme_hist"
