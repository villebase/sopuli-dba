"""ADR-006 rules 1 and 2 for drivers, and the mechanism they share with stores.

The absent-driver path is what `04-testing.md` §5 asks for per backend: *resolve
a store whose extra is uninstalled and assert the whole contract -- the message
names the correct extra, the category, the code, and the exit code.* Without it
the clean error rots into a traceback the first time a module is renamed, which
no other test can see, because every other test imports the module successfully.

Nothing here depends on whether ``oracledb`` is installed on the machine running
it. That is deliberate: the developer environment is ``sopuli-dba[all]`` and CI
runs a base cell, so a test that read the real answer would assert different
things in the two places.
"""

from __future__ import annotations

import ast
import builtins
import importlib.util
import json
import os
import subprocess
import sys
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NoReturn

import pytest

from sopuli.config.model import Config, ExpandedTarget, Runtime, Target
from sopuli.config.targets import TARGET_TYPES
from sopuli.diagnostics import MISSING_DRIVER, WARNINGS, install_diagnostics
from sopuli.driver.protocol import DriverContext
from sopuli.driver.registry import (
    CONNECTING_COMMANDS,
    DRIVER_NOT_IMPLEMENTED,
    DRIVER_NOT_INSTALLED,
    DRIVERS,
    DatabaseDriver,
    DriverNotImplementedError,
    DriverNotInstalledError,
    driver_for,
    installed,
    require_command,
    resolve,
)
from sopuli.exit_codes import ExitCode
from sopuli.extras import MISSING_CLIENT, MISSING_MODULE, install_hint, missing_kind
from sopuli.install_shape import NOT_IMPLEMENTED, status_of, survey
from sopuli.output.document import Diagnostic

ORACLE = DRIVERS["oracle"]


def target(name: str = "cdb1-pdb-orders", type_name: str = "oracle") -> Target:
    return Target(name=name, type=type_name, dsn="db.example.com:1521/PDB1")


def generated(name: str, *, target_set: str = "appdb") -> ExpandedTarget:
    """A target that exists because a ``target_sets:`` entry made it.

    Which is most of them: §2's own worked example writes one set and gets
    twenty-one PDBs. The warning is asserted against these rather than against
    explicit entries because that is the estate an operator actually has.
    """
    return ExpandedTarget(target=target(name), target_set=target_set)


#: A driver whose module and client are both here -- the healthy row.
#:
#: ``provides`` is ``json``, a stdlib module, and that is the whole trick: it
#: makes this constant mean *the client is present* on every machine, rather than
#: meaning whatever `oracledb`'s install state happens to be. Naming `oracledb`
#: here would make the tests below assert one thing in the developer environment,
#: which is `sopuli-dba[all]`, and another in CI's base cell -- which is the rule
#: this module's docstring already sets.
PRESENT = DatabaseDriver(
    module="sopuli.driver.oracle.session", extra="oracle", provides=frozenset({"json"})
)

#: The module is here and the client is not: `pip` fixes it, and the message says
#: so.
CLIENT_MISSING = DatabaseDriver(
    module="sopuli.driver.oracle.session", extra="oracle", provides=frozenset({"no_such_client"})
)

#: No module in this build, and an extra all the same: the state of a type the
#: config accepts before its driver is written, as ``postgresql`` was.
NO_MODULE = DatabaseDriver(
    module="sopuli.driver.nowhere", extra="oracle", provides=frozenset({"no_such_client"})
)


def warnings(driver: DatabaseDriver, targets: int = 1) -> list[Diagnostic]:
    """What `config validate` says about ``targets`` targets served by ``driver``.

    Through the survey and :func:`install_diagnostics`, which is the
    only thing that answers "can this machine serve it" -- `doctor` reads the
    same function at ``level="error"``. The registries are injected for the
    reason :func:`~sopuli.install_shape.survey` takes them at all: the states
    that matter are unreachable from the real tables on any one machine.
    """
    config = Config(
        version=1,
        expanded_targets=tuple(generated(f"pdb-{index}") for index in range(targets)),
    )
    return install_diagnostics(
        survey(config, backends={}, drivers={"oracle": driver}), level="warning"
    )


# ----------------------------------------------------------- the two lists ---


def test_every_type_the_config_accepts_has_a_driver() -> None:
    """A type the config layer accepts and this one has never heard of would
    fail at connect time with a ``KeyError`` -- precisely the traceback rule 2
    exists to prevent, arriving after the plan was printed."""
    assert set(TARGET_TYPES) == set(DRIVERS)


@pytest.mark.parametrize("product", sorted(DRIVERS))
def test_a_product_has_no_profiles_exactly_where_its_profile_check_is_not_applicable(
    product: str,
) -> None:
    """Two fields say one fact about the product: `account list` refuses a
    `profile:` rule from ``no_profiles`` with no connection (#1598), and
    `report accounts` reads the profile check as not applicable."""
    entry = DRIVERS[product]
    assert (entry.no_profiles is not None) == ("profile" in entry.not_applicable)


def test_the_oracle_entry_names_the_module_that_pip_installs() -> None:
    """`oracledb`, not `python-oracledb`: Oracle calls it the second everywhere
    it is written about, and the second resolves to nothing at all."""
    assert ORACLE.provides == frozenset({"oracledb"})
    assert ORACLE.install_command == 'pip install "sopuli-dba[oracle]"'


# --------------------------------------------------------- the absent driver ---


def test_an_uninstalled_driver_is_the_whole_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    """The message names the extra, and the error carries the category, the code
    and the exit code a consumer branches on."""
    monkeypatch.setitem(sys.modules, "sopuli.driver.oracle", None)
    monkeypatch.setattr(
        "sopuli.driver.registry.importlib.import_module",
        _raising(ModuleNotFoundError("No module named 'oracledb'", name="oracledb")),
    )

    with pytest.raises(DriverNotInstalledError) as refused:
        resolve(target())

    rendered = str(refused.value)
    assert 'target "cdb1-pdb-orders"' in rendered
    assert 'pip install "sopuli-dba[oracle]"' in rendered
    assert refused.value.hint == f"install it with:  {install_hint('oracle')}"
    assert "pipx runpip sopuli-dba install" in str(refused.value.hint)
    assert refused.value.category == "config"
    assert refused.value.code == DRIVER_NOT_INSTALLED
    assert refused.value.exit_code == ExitCode.CONFIG_INVALID


def test_a_missing_system_library_names_the_system_package(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """pyodbc is installed and unixODBC is not: the import fails with an
    ``ImportError`` that is no missing module (#1549). The operator gets the
    system packages to install, not a traceback."""
    monkeypatch.setattr(
        "sopuli.driver.registry.importlib.import_module",
        _raising(ImportError("libodbc.so.2: cannot open shared object file", name="pyodbc")),
    )

    with pytest.raises(DriverNotInstalledError) as refused:
        resolve(Target(name="mssql-dev", type="mssql", dsn="db.example.com:1433"))

    assert "libodbc.so.2" in str(refused.value)
    assert "unixODBC" in str(refused.value.hint)
    assert refused.value.exit_code == ExitCode.CONFIG_INVALID


@pytest.mark.parametrize(
    ("type_name", "failing"),
    [("oracle", "oracledb"), ("mssql", "sopuli.driver.mssql.statements")],
    ids=["no system library", "not the client's import"],
)
def test_another_import_error_is_not_hidden(
    monkeypatch: pytest.MonkeyPatch, type_name: str, failing: str
) -> None:
    """Only the client's own import, on a driver that names a system library,
    is reported as not installed. Anything else, such as a name this tool's
    own module no longer exports, is a fault in this tool and stays one."""
    monkeypatch.setattr(
        "sopuli.driver.registry.importlib.import_module",
        _raising(ImportError(f"cannot import name 'x' from '{failing}'", name=failing)),
    )

    with pytest.raises(ImportError, match="cannot import name"):
        resolve(target(type_name=type_name))


def test_a_driver_this_build_does_not_have_never_says_pip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nothing the operator installs fixes it, so the message must not carry an
    install line."""
    monkeypatch.setitem(DRIVERS, "postgresql", NO_MODULE)

    with pytest.raises(DriverNotImplementedError) as refused:
        resolve(target(type_name="postgresql"))

    assert "this build has no postgresql driver yet" in str(refused.value)
    assert "pip install" not in str(refused.value)
    assert refused.value.code == DRIVER_NOT_IMPLEMENTED == "SOPULI-20006"


def test_a_bad_import_inside_the_driver_is_ours_and_is_re_raised(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The expensive mistake a bare ``except ImportError`` makes: it sends
    somebody to `pip` forever over a typo of ours, and costs us the stack
    trace."""
    monkeypatch.setattr(
        "sopuli.driver.registry.importlib.import_module",
        _raising(
            ModuleNotFoundError(
                "No module named 'sopuli.driver.oracle.typo'", name="sopuli.driver.oracle.typo"
            )
        ),
    )

    with pytest.raises(ModuleNotFoundError):
        resolve(target())


def test_driver_for_hands_the_context_to_the_module(monkeypatch: pytest.MonkeyPatch) -> None:
    """The run's context reaches the driver module untouched, and what the
    module builds is what the caller gets."""
    seen: list[DriverContext] = []
    built = object()

    def build_driver(context: DriverContext) -> object:
        seen.append(context)
        return built

    monkeypatch.setattr(
        "sopuli.driver.registry.resolve", lambda target: SimpleNamespace(build_driver=build_driver)
    )
    context = DriverContext(env={}, correlation_id="run-id", runtime=Runtime())

    assert driver_for(target(), context) is built
    assert seen == [context]


def test_a_command_the_driver_is_not_written_for_is_refused() -> None:
    """Refused with SOPULI-20006 before any credential is resolved or socket
    opened, so its per-target handler reports it and the run carries on
    (#1040). The message names what the driver can run, and the hint the
    command asked for."""
    with pytest.raises(DriverNotImplementedError) as refused:
        require_command(target("pg-dev", "postgresql"), "account.unlock")

    assert refused.value.code == DRIVER_NOT_IMPLEMENTED
    assert (
        "can run only `doctor`, `account expire-password`, `account list`, "
        "`account reset-password`, `account suspend`, `creds apply`, `creds check`, "
        "`creds finish-rollover`, `creds generate`, `creds rotate`, `creds status`, "
        "`report accounts`, `report history`, `report privileges`, `sql run`, "
        "`user apply` there yet"
    ) in refused.value.message
    assert "`account unlock` is not written for it" in str(refused.value.hint)


def test_creds_check_is_let_through_on_postgresql() -> None:
    """#1067: the driver verifies by login, so `creds check` runs there."""
    require_command(target("pg-dev", "postgresql"), "creds.check")


@pytest.mark.parametrize(
    "command",
    [
        "creds.check",
        "creds.apply",
        "creds.rotate",
        "creds.generate",
        "creds.status",
        "creds.finish-rollover",
    ],
)
def test_the_uc1_commands_are_let_through_on_mysql(command: str) -> None:
    """#1223, and #1224 for `finish-rollover`."""
    require_command(target("mysql-dev", "mysql"), command)


@pytest.mark.parametrize(
    "command",
    ["account.list", "account.reset-password", "account.suspend", "account.expire-password"],
)
def test_the_uc2_commands_are_let_through_on_mysql(command: str) -> None:
    """#1225."""
    require_command(target("mysql-dev", "mysql"), command)


@pytest.mark.parametrize(
    "command",
    [
        "creds.check",
        "creds.apply",
        "creds.rotate",
        "creds.generate",
        "creds.status",
        "creds.finish-rollover",
        "account.list",
        "account.reset-password",
        "account.suspend",
        "account.expire-password",
    ],
)
def test_the_uc1_and_uc2_commands_are_let_through_on_mariadb(command: str) -> None:
    """#1270, #1271 and #1272."""
    require_command(target("mariadb-dev", "mariadb"), command)


def test_account_list_is_let_through_on_postgresql() -> None:
    """#1201: the driver resolves a `role:` predicate, so `account list` runs."""
    require_command(target("pg-dev", "postgresql"), "account.list")


@pytest.mark.usefixtures("no_sql_run_on_mssql")
def test_sql_run_is_refused_where_it_is_not_written() -> None:
    """The shared set does not list `sql.run`: each driver names it, so a
    driver whose entry leaves it out is refused (UC-3 §5). Every product
    runs it (#1733), so the fixture makes SQL Server such a driver."""
    assert "sql.run" not in CONNECTING_COMMANDS
    with pytest.raises(DriverNotImplementedError):
        require_command(target("dev", "mssql"), "sql.run")


@pytest.mark.parametrize("kind", ["oracle", "postgresql", "mysql", "mariadb", "mssql"])
def test_sql_run_is_let_through_where_it_is_written(kind: str) -> None:
    """UC-3 is written for Oracle (#1661), PostgreSQL (#1694), MySQL and
    MariaDB (#1718), and SQL Server (#1733)."""
    require_command(target("dev", kind), "sql.run")


def test_a_driver_written_for_every_command_refuses_none() -> None:
    require_command(target(), "creds.apply")


def test_a_command_the_driver_lists_is_not_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """How a driver grows: one command at a time, by name."""
    monkeypatch.setitem(
        DRIVERS, "postgresql", replace(DRIVERS["postgresql"], commands=frozenset({"creds.apply"}))
    )

    require_command(target("pg-dev", "postgresql"), "creds.apply")
    with pytest.raises(DriverNotImplementedError) as refused:
        require_command(target("pg-dev", "postgresql"), "creds.check")
    assert "can run only `doctor`, `creds apply` there yet" in refused.value.message


def test_the_connecting_commands_are_uc1_uc2_and_three_reports() -> None:
    """Pinned so that adding a command is a deliberate, reviewed line: UC-1 and
    UC-2, and UC-5's `report accounts`, `report history` and `report
    privileges`. Every finished driver but Oracle's lists this set."""
    assert (
        frozenset(
            {
                "account.list",
                "account.reset-password",
                "account.suspend",
                "account.expire-password",
                "creds.check",
                "creds.apply",
                "creds.rotate",
                "creds.generate",
                "creds.status",
                "creds.finish-rollover",
                "report.accounts",
                "report.history",
                "report.privileges",
            }
        )
        == CONNECTING_COMMANDS
    )
    assert DRIVERS["oracle"].commands is None


@pytest.mark.parametrize("kind", ["postgresql", "mysql", "mariadb", "mssql"])
def test_the_finished_drivers_share_the_connecting_commands(kind: str) -> None:
    """One shared set, so a new command reaches every finished product at once
    (#1636). A copy per driver once left out `creds status` on SQL Server
    (#1631). A new product's driver, built one command at a time, lists a set
    of its own until it is finished. Beyond the shared set a finished driver
    lists only `sql run` and `user apply`, which are written one product at a
    time (UC-3, UC-4)."""
    commands = DRIVERS[kind].commands
    assert commands is not None
    assert commands >= CONNECTING_COMMANDS
    assert commands - CONNECTING_COMMANDS <= {"sql.run", "user.apply"}


def test_user_apply_is_let_through_on_four_products_and_refused_on_sql_server() -> None:
    """UC-4 is built on Oracle, PostgreSQL (#1763), MySQL (#1776) and MariaDB
    (#1788); SQL Server is still refused."""
    require_command(target("pg-dev", "postgresql"), "user.apply")
    require_command(target("my-dev", "mysql"), "user.apply")
    require_command(target("maria-dev", "mariadb"), "user.apply")
    with pytest.raises(DriverNotImplementedError):
        require_command(target("ms-dev", "mssql"), "user.apply")


def test_every_creds_account_and_report_verb_is_a_connecting_command() -> None:
    """Every verb in these three groups opens a session and calls
    `require_command`. One left out of the set would run on Oracle and be
    refused as not written on every other product."""
    real = _command_names()
    grouped = {name for name in real if name.split(".")[0] in {"creds", "account", "report"}}
    assert grouped == CONNECTING_COMMANDS


def test_doctor_is_never_refused_whoever_asks() -> None:
    """`doctor` is exempt in the gate itself, not only because its one caller
    skips the gate."""
    require_command(target("pg-dev", "postgresql"), "doctor")


def _command_names() -> set[str]:
    """Every verb's dotted name, as the run document spells it."""
    import click

    from sopuli.cli import cli

    names: set[str] = set()

    def walk(group: click.Group, prefix: tuple[str, ...]) -> None:
        for name, command in group.commands.items():
            if isinstance(command, click.Group):
                walk(command, (*prefix, name))
            else:
                names.add(".".join((*prefix, name)))

    walk(cli, ())
    return names


def test_every_listed_command_is_a_real_command_name() -> None:
    """A misspelling, or the spaced form (`creds apply`), would refuse that
    command on every target of the driver, and say only that it is not
    written yet."""
    real = _command_names()
    assert "creds.apply" in real, "the walk finds the dotted names"
    for kind, entry in DRIVERS.items():
        for name in entry.commands or ():
            assert name in real, f"{kind} lists {name!r}, which is no command"


def test_driver_for_lets_a_missing_driver_through(monkeypatch: pytest.MonkeyPatch) -> None:
    """The structured error `resolve` raises is the one the caller sees, so a
    missing client is still exit 9 with the install line, not a traceback."""
    monkeypatch.setattr(
        "sopuli.driver.registry.resolve",
        _raising(DriverNotInstalledError("not installed", hint="install it")),
    )

    with pytest.raises(DriverNotInstalledError):
        driver_for(target(), DriverContext(env={}, correlation_id="run-id", runtime=Runtime()))


def _source(module: str) -> ast.Module:
    """``module``'s source, read from the file so that the vendor client is
    never imported."""
    spec = importlib.util.find_spec(module)
    assert spec is not None, f"{module} not found"
    assert spec.origin is not None, f"{module} has no source file"
    return ast.parse(Path(spec.origin).read_text(encoding="utf-8"))


def _exports_build_driver(tree: ast.Module) -> bool:
    """Whether ``tree`` defines a top-level ``build_driver`` that takes the
    context and nothing else, which is how `driver_for` calls it."""
    return any(
        isinstance(node, ast.FunctionDef)
        and node.name == "build_driver"
        and len(node.args.posonlyargs) + len(node.args.args) == 1
        and not node.args.kwonlyargs
        for node in tree.body
    )


#: Types the config accepts whose driver module is not written yet. Each
#: resolves to `DriverNotImplementedError`, and the test below fails once its
#: module exists, so the entry leaves this set in the PR that writes it.
UNWRITTEN: frozenset[str] = frozenset()

WRITTEN = sorted(set(DRIVERS) - UNWRITTEN)


@pytest.mark.parametrize("type_name", sorted(UNWRITTEN))
def test_an_unwritten_driver_has_no_module_yet(type_name: str) -> None:
    assert status_of(DRIVERS[type_name]) == NOT_IMPLEMENTED


@pytest.mark.parametrize("type_name", WRITTEN)
def test_every_registered_driver_module_exports_build_driver(type_name: str) -> None:
    """`driver_for` calls `build_driver(context)` on the module. A driver added
    to `DRIVERS` without it, or with another signature, would raise inside a
    per-target handler, and every target of that type would be reported as
    unreachable. Read from the source, so the check runs on tier 0 with no
    client installed."""
    assert _exports_build_driver(_source(DRIVERS[type_name].module))


@pytest.mark.parametrize(
    "source",
    [
        "def connect(context): ...",
        "def build_driver(): ...",
        "def build_driver(context, extra): ...",
        "def build_driver(context, *, extra): ...",
    ],
)
def test_the_build_driver_check_can_fail(source: str) -> None:
    """The check above is only worth something if it can say no: to a module
    without the factory, and to one whose factory `driver_for` cannot call."""
    assert not _exports_build_driver(ast.parse(source))


def _exports_client_report(tree: ast.Module) -> bool:
    """Whether ``tree`` defines a top-level ``client_report`` that takes exactly
    the keywords ``env`` and ``runtime``, which is how `doctor` calls it."""
    return any(
        isinstance(node, ast.FunctionDef)
        and node.name == "client_report"
        and not node.args.posonlyargs
        and not node.args.args
        and {arg.arg for arg in node.args.kwonlyargs} == {"env", "runtime"}
        for node in tree.body
    )


@pytest.mark.parametrize("type_name", WRITTEN)
def test_every_registered_driver_module_exports_client_report(type_name: str) -> None:
    """`doctor` asks each configured driver's module for its client lines. A
    driver without the hook would end `doctor` with a traceback, the one
    command that must survive a broken machine."""
    assert _exports_client_report(_source(DRIVERS[type_name].module))


@pytest.mark.parametrize(
    "source",
    [
        "def client_version(): ...",
        "def client_report(env, runtime): ...",
        "def client_report(*, env): ...",
    ],
)
def test_the_client_report_check_can_fail(source: str) -> None:
    assert not _exports_client_report(ast.parse(source))


def test_the_three_way_reading_is_the_one_the_stores_use() -> None:
    """The mechanism is shared (`sopuli/extras.py`) precisely because it is
    subtle: three different failures arrive as one exception and only one of
    them is "install the extra"."""

    def reading(missing: str) -> str | None:
        return missing_kind(
            ModuleNotFoundError(name=missing),
            module=ORACLE.module,
            provides=ORACLE.provides,
            extra=ORACLE.extra,
        )

    assert reading("oracledb") == MISSING_CLIENT
    assert reading(ORACLE.module) == MISSING_MODULE
    assert reading("something.else") is None


# ------------------------------------------------------------- the warning ---


def test_config_validate_warns_once_per_type_however_many_targets() -> None:
    """Where this parts company with the store version, and why.

    An estate generates targets by the dozen from one ``target_sets:`` entry, so
    twenty-one PDBs missing ``oracledb`` would be twenty-one identical lines
    saying to run one command. A store is written out by hand and its name is
    the thing to go and look at; a target may not appear in the file at all.
    """
    (found,) = warnings(CLIENT_MISSING, targets=3)

    assert found.code == MISSING_DRIVER
    assert found.level == "warning"
    assert "3 targets" in found.message
    assert "pdb-0" in found.message
    assert 'pip install "sopuli-dba[oracle]"' in found.message


def test_the_verb_agrees_with_the_count() -> None:
    """A warning is read by somebody already having a bad morning; it should at
    least be a sentence."""
    one = warnings(CLIENT_MISSING, targets=1)[0].message
    many = warnings(CLIENT_MISSING, targets=2)[0].message

    assert "declares type" in one
    assert "declare type" in many
    assert "declares type" not in many


def test_one_target_is_named_rather_than_counted() -> None:
    (found,) = warnings(CLIENT_MISSING, targets=1)

    assert '"pdb-0"' in found.message
    assert "1 targets" not in found.message


def test_an_unwritten_driver_is_not_sent_to_pip() -> None:
    """A driver with no module is not sent to `pip`, however much its extra
    suggests otherwise: installing ``psycopg`` does not write the driver."""
    (found,) = warnings(NO_MODULE)

    assert found.level == "warning"
    assert found.code == MISSING_DRIVER
    assert "pip install" not in found.message
    assert "this build has no oracle driver yet" in found.message


def test_the_warning_is_a_warning_here_and_an_error_in_doctor() -> None:
    """One fact, two judgements of what it is worth.

    `config validate` says the file is fine and this machine is not; `doctor`
    says it cannot reach the estate and exits 9. Both read the same survey
    through the same function, so the sentence cannot drift between them --
    which is why one function computes it rather than one per command.
    """
    config = Config(version=1, expanded_targets=(generated("pdb-0"),))
    shape = survey(config, backends={}, drivers={"oracle": NO_MODULE})

    (as_warning,) = install_diagnostics(shape, level="warning")
    (as_error,) = install_diagnostics(shape)

    assert (as_warning.level, as_error.level) == ("warning", "error")
    assert as_warning.code == as_error.code
    assert as_warning.message == as_error.message


def test_an_installed_driver_warns_about_nothing() -> None:
    assert warnings(PRESENT) == []


def test_the_warning_is_its_own_code_and_is_registered() -> None:
    """Not a widening of ``SOPULI-W003``, whose registered description names a
    ``vaults:`` entry. One code meaning "some backend or other is missing" would
    leave a consumer unable to tell a store it cannot reach from a database it
    cannot reach, which are different outages."""
    assert MISSING_DRIVER in WARNINGS
    assert "SOPULI-20002" in WARNINGS[MISSING_DRIVER]
    assert MISSING_DRIVER != "SOPULI-W003"


# ------------------------------------------------------- asking, not importing ---

#: A vendor package whose import is *observable* -- it writes a file and says so.
#:
#: ADR-006 rule 3 is about the side effects of an import, which for an SDK can
#: mean reading a config file or reaching a metadata service. A stub is how this
#: suite gets to watch one happen: the real `oracledb` imports quietly, and on a
#: base cell it is not there to import at all.
STUB_CLIENT = """import os, pathlib

pathlib.Path(os.environ["SOPULI_IMPORT_MARKER"]).write_text("imported", encoding="utf-8")
"""

#: Run in a subprocess because the claim is about a *process*. Asserting
#: ``"oracledb" not in sys.modules`` inside this session would assert it about a
#: session that has already imported whatever the tests before it imported --
#: and `pytest-randomly` decides what those were. The suite would pass while
#: ``test_driver_registry`` sorts before ``test_oracle_*``, and any seed that
#: moved one Oracle module earlier would redden it: the driver fixtures
#: ``importorskip`` ``sopuli.driver.oracle.session``, which imports `oracledb` at
#: module scope on purpose (rule 1). One subprocess, and the guard is true rather
#: than order-dependent.
PROBE = """
import json
import sys

from sopuli.driver.registry import DRIVERS, installed

answer = installed(DRIVERS["oracle"])
print(json.dumps({
    "answer": answer,
    "loaded": sorted(name for name in sys.modules if name.split(".")[0] == "oracledb"),
}))
"""


def _ask_in_a_clean_interpreter(tmp_path: Path) -> tuple[dict[str, object], Path]:
    """Ask ``installed`` the question once, in a process that has imported nothing.

    The stub goes on ``PYTHONPATH``, which precedes site-packages, so it is the
    `oracledb` the probe finds whether or not the real one is installed. That is
    what keeps this module's promise -- nothing here depends on how this machine
    happens to be installed -- while still measuring the property on a base cell,
    where there would otherwise be no client to refrain from importing.
    """
    (tmp_path / "oracledb.py").write_text(STUB_CLIENT, encoding="utf-8")
    marker = tmp_path / "import-happened"
    # Prepended rather than assigned: a `PYTHONPATH` the parent set is how a
    # checkout that is not installed finds `sopuli` at all, and discarding it
    # would make this pass or fail on how the machine was set up.
    path = os.pathsep.join(filter(None, (str(tmp_path), os.environ.get("PYTHONPATH"))))

    finished = subprocess.run(
        [sys.executable, "-c", PROBE],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PYTHONPATH": path, "SOPULI_IMPORT_MARKER": str(marker)},
    )

    assert finished.returncode == 0, f"the probe itself failed:\n{finished.stderr}"
    return dict(json.loads(finished.stdout.strip().splitlines()[-1])), marker


def test_installed_answers_without_importing(tmp_path: Path) -> None:
    """ADR-006 rule 3: asking must not run a vendor package's import side
    effects, which for an SDK can mean reading a config file or reaching a
    metadata service."""
    report, marker = _ask_in_a_clean_interpreter(tmp_path)

    assert report["loaded"] == [], "asking imported the client"
    assert not marker.exists(), "asking ran the client's import side effects"


def test_the_probe_is_looking_at_a_client_it_could_have_imported(tmp_path: Path) -> None:
    """The half that keeps the test above from passing for the wrong reason.

    A probe that found no `oracledb` at all would assert that nothing was
    imported and mean nothing by it -- which is what the old in-session version
    did on a base cell, and what it did in this one on any seed that had already
    imported the real client. ``answer`` is the stub being found: `installed`
    says yes, having looked and not imported.
    """
    report, _ = _ask_in_a_clean_interpreter(tmp_path)

    assert report["answer"] is True


def test_asking_never_reaches_the_import_machinery(monkeypatch: pytest.MonkeyPatch) -> None:
    """The same rule as a property of the call, asserted in-session.

    Weaker than the subprocess -- it says *this function* does not import, not
    that nothing did -- and it is here because it is the one that fails
    legibly. A rewrite of :func:`installed` that reaches for an import names
    itself here, where the subprocess reports a process state and leaves the
    reader to find out which call produced it.
    """
    real_import = builtins.__import__

    def refuse_the_client(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.split(".")[0] in ORACLE.provides:
            raise AssertionError(f"installed() imported {name!r}")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse_the_client)
    monkeypatch.setattr(
        "importlib.import_module",
        _raising(AssertionError("installed() reached importlib.import_module")),
    )

    installed(ORACLE)


def _raising(exc: BaseException) -> Callable[..., NoReturn]:
    """An ``import_module`` that fails in a chosen way.

    Patching the import rather than uninstalling a package is what keeps these
    assertions the same on every machine -- the developer environment is
    ``sopuli-dba[all]`` and CI runs a base cell, so reading the real answer
    would assert different things in the two places.
    """

    def raise_it(*_args: object, **_kwargs: object) -> NoReturn:
        raise exc

    return raise_it
