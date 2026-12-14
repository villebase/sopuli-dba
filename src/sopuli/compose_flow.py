"""``config compose``'s questions (#1863).

The questions come in the order of the design (§5.1): the product, the
targets, the jobs, the store, the applications, the ``sql run`` login. Each
answer is checked as soon as it is given, by the loader's own validation on
everything answered so far, and a refused answer is asked again with the
loader's message. The DBA learns about a bad DSN at the DSN, not at the end.

The asking is an :class:`Asker`, so the CLI wraps click's prompts and a test
scripts the answers. Nothing here reads a terminal or writes a file.

**No secret is asked for.** A login's password is always a *source*: an
environment variable's name, a keyring entry, a prompt at each run, or a
wallet (invariant 1). A loader message never repeats a refused DSN, so a
password typed into one by mistake is not shown back.
"""

from __future__ import annotations

import unicodedata
from dataclasses import replace
from pathlib import PurePosixPath, PureWindowsPath
from typing import Protocol

from sopuli.config.compose import (
    CA_FILE_KEYS,
    MYSQL_FAMILY,
    TLS_NO_VERIFY,
    TLS_NONE,
    TLS_VERIFY,
    Answers,
    ApplicationAnswer,
    Credential,
    FileStore,
    HashicorpStore,
    OciStore,
    Store,
    TargetAnswer,
    default_template,
    key_folder,
    preview,
    render,
    validate_text,
)
from sopuli.config.errors import ConfigError
from sopuli.config.products import oracle_dsn_holds_a_login
from sopuli.config.references import PRODUCTION
from sopuli.config.secret_refs import parse_secret_ref
from sopuli.config.targets import ADMIN_PASSWORD_ENV, EXTERNAL, ORACLE_SCOPES

__all__ = ["PRODUCTS", "Asker", "ask_answers"]

PRODUCTS = ("oracle", "postgresql", "mysql", "mariadb", "mssql")

DSN_EXAMPLES = {
    "oracle": "host:port/service, such as db.example.com:1521/ORCLPDB1, or a TNS alias",
    "postgresql": "host:port, such as db.example.com:5432",
    "mysql": "host:port, such as db.example.com:3306",
    "mariadb": "host:port, such as db.example.com:3306",
    "mssql": "host:port, such as db.example.com:1433",
}

NO_SCOPE = "none"
HASHICORP_LOGINS = ("token", "oidc")
OCI_LOGINS = ("config_file", "instance_principal", "resource_principal", "session_token")
RUN_AS_PASSWORD_ENV = "SOPULI_RUN_AS_PASSWORD"

#: The TLS answer that keeps verification on and names a CA file (#1870). The
#: answers only, not a TargetAnswer value: it becomes TLS_VERIFY and a path.
TLS_CA_FILE = "verify-with-ca-file"

#: click lists the answers after it. `verify` checks the server's certificate
#: against the system's CAs; `encrypt-only` encrypts without checking it.
TLS_QUESTION = "How the tool reaches the server over TLS"

MSSQL_PRIVATE_CA = (
    "SQL Server's client checks the server's certificate against the operating "
    "system's trust store. If a private CA issued it, add that CA to the trust "
    "store of the machine the tool runs on."
)

KV_V1_REFUSED = (
    "KV version 1 has no compare-and-set, so a changing command would need "
    "`locking: advisory-only`, which turns off a safety check. compose does "
    "not write that for you. Use a KV version 2 mount, or edit the file "
    "yourself after reading the reference's section 3a, `locking:`."
)

FILE_STORE_CAVEAT = (
    "A file store keeps the passwords in one encrypted file on this machine. "
    "It is for trying the tool out: not for production, not for people's own "
    "passwords, and no application on another machine can read it."
)

ORACLE_DSN_WITH_LOGIN = (
    "That connection holds an `@`, so it can carry a user and a password, and "
    "this file never holds a password. Give host:port/service or a TNS alias; "
    "the admin login is asked next."
)

#: An account no file declares, to check an application's name before its
#: accounts are asked: a template its name breaks fails with this one too.
PLACEHOLDER_ACCOUNT = "sopuli_compose_check"

NO_VAULT_FOR_PROD = (
    "Application passwords on a `prod` target need a vault: a local file store "
    "never holds a `prod` password. The file will have no applications. "
    "doctor, report and sql run still work, and you can add a vault later."
)


class Asker(Protocol):
    """How compose asks. The CLI wraps click; a test scripts the answers."""

    def text(self, prompt: str, *, default: str | None = None) -> str: ...

    def choice(
        self, prompt: str, options: tuple[str, ...], *, default: str | None = None
    ) -> str: ...

    def confirm(self, prompt: str, *, default: bool) -> bool: ...

    def say(self, message: str) -> None: ...


class _PlainText:
    """An :class:`Asker` that asks again for text holding a control character
    or a Unicode line break (#1869).

    YAML reads U+0085, U+2028 and U+2029 as line breaks, so one typed into a
    value written beside a comment would end the comment early. The loader
    refuses a control character, but its message names a position in the
    file, not the answer that held it.
    """

    def __init__(self, asker: Asker) -> None:
        self._asker = asker

    def text(self, prompt: str, *, default: str | None = None) -> str:
        while True:
            answer = self._asker.text(prompt, default=default)
            bad = next((c for c in answer if unicodedata.category(c) in UNPRINTABLE), None)
            if bad is None:
                return answer
            self._asker.say(
                f"That answer holds U+{ord(bad):04X}, a control, format or line-break "
                "character, which a config file cannot show as typed. Type it again "
                "without it."
            )

    def choice(self, prompt: str, options: tuple[str, ...], *, default: str | None = None) -> str:
        return self._asker.choice(prompt, options, default=default)

    def confirm(self, prompt: str, *, default: bool) -> bool:
        return self._asker.confirm(prompt, default=default)

    def say(self, message: str) -> None:
        self._asker.say(message)


#: Unicode categories refused in a typed answer: controls (U+0085 among
#: them), the line and paragraph separators, and format characters, such as
#: a bidi override or a zero-width space, which make the file show something
#: other than what the loader reads.
UNPRINTABLE = frozenset({"Cc", "Cf", "Zl", "Zp"})


def ask_answers(asker: Asker) -> Answers:
    """Ask every question, and return answers that validate together."""
    asker = _PlainText(asker)
    product = asker.choice("Database product", PRODUCTS)
    answers = Answers(product=product, targets=_ask_targets(asker, product))

    wants_applications = asker.confirm("Manage application passwords?", default=True)
    wants_sql_run = asker.confirm("Run statements with `sopuli sql run`?", default=False)

    if wants_applications:
        store = _ask_store(asker, answers)
        if store is not None:
            answers = replace(answers, store=store)
            answers = _ask_applications(asker, answers)
    if wants_sql_run:
        answers = replace(answers, run_as=_ask_run_as(asker, answers))
    return answers


def _ask_targets(asker: Asker, product: str) -> tuple[TargetAnswer, ...]:
    targets: list[TargetAnswer] = []
    while True:
        target = _ask_target(asker, product, used={t.name for t in targets})
        try:
            validate_text(render(Answers(product, (*targets, target))))
        except ConfigError as error:
            asker.say(str(error))
            continue
        targets.append(target)
        if not asker.confirm("Add another target?", default=False):
            return tuple(targets)


def _ask_target(asker: Asker, product: str, *, used: set[str]) -> TargetAnswer:
    while True:
        name = asker.text("Target name, such as dev-alpha")
        if name not in used:
            break
        asker.say(f"A target named {name!r} is already in this file. Give another name.")
    environment = asker.text("Environment (`prod` marks production)", default="dev")
    while True:
        dsn = asker.text(f"Connection ({DSN_EXAMPLES[product]})")
        if product != "oracle" or not oracle_dsn_holds_a_login(dsn):
            break
        # The loader's rule (#1865), asked again here before the login
        # questions, without repeating what was typed.
        asker.say(ORACLE_DSN_WITH_LOGIN)
    admin = _ask_credential(asker, product, who="admin login", taken=None)
    scope: str | None = None
    container: str | None = None
    if product == "oracle":
        answer = asker.choice(
            "Oracle container the DSN must reach", (NO_SCOPE, *ORACLE_SCOPES), default=NO_SCOPE
        )
        if answer != NO_SCOPE:
            scope = answer
            container = asker.text("Container name (blank for none)", default="") or None
        return TargetAnswer(name, environment, dsn, admin, scope, container)
    tls, ca_file = _ask_tls(asker, product, prod=environment == PRODUCTION)
    return TargetAnswer(name, environment, dsn, admin, tls=tls, ca_file=ca_file)


def _ask_tls(asker: Asker, product: str, *, prod: bool) -> tuple[str, str | None]:
    """How the tool reaches the server, and a CA file where one is named (#1870).

    A `prod` target is offered only the answers that check the server's
    certificate. SQL Server has no CA file key, so a `prod` SQL Server target
    has one answer, and is told what to do about a private CA instead.
    """
    options: tuple[str, ...] = (TLS_VERIFY,)
    if product in CA_FILE_KEYS:
        options += (TLS_CA_FILE,)
    if not prod:
        options += (TLS_NO_VERIFY, TLS_NONE)
    if product not in CA_FILE_KEYS:
        asker.say(MSSQL_PRIVATE_CA)
    if len(options) == 1:
        return TLS_VERIFY, None
    answer = asker.choice(TLS_QUESTION, options, default=TLS_VERIFY)
    if answer != TLS_CA_FILE:
        return answer, None
    while True:
        path = asker.text("The CA file that issued the server's certificate")
        if _is_absolute(path):
            return TLS_VERIFY, path
        asker.say(
            f"{path!r} is not an absolute path. The database client reads it as "
            "written, and does not expand `~`. Give an absolute path."
        )


def _ask_credential(
    asker: Asker, product: str, *, who: str, taken: frozenset[str] | None
) -> Credential:
    """A login's user name and where its password comes from.

    ``taken`` is ``None`` for an admin login, whose variable defaults to
    SOPULI_DB_ADMIN_PASSWORD and may be shared with other admins. For the
    `sql run` login it holds the variables the admins use, which it may not
    reuse.
    """
    methods = ("env", "prompt", "keyring", *((EXTERNAL,) if product == "oracle" else ()))
    method = asker.choice(f"Where the {who}'s password comes from", methods, default="env")
    if method == EXTERNAL:
        return Credential(EXTERNAL)
    username = asker.text(f"The {who}'s user name")
    if method == "keyring":
        return Credential(method, username, entry=asker.text("Keyring entry name"))
    if method != "env":
        return Credential(method, username)
    if taken is None:
        # Each admin names its variable, so targets whose admins have
        # different passwords can be reached in one run. The default is
        # written as no `password_env`, which the loader reads as it.
        variable = asker.text(
            "Environment variable that holds its password", default=ADMIN_PASSWORD_ENV
        )
        return Credential(
            method, username, password_env=None if variable == ADMIN_PASSWORD_ENV else variable
        )
    return Credential(method, username, password_env=_ask_run_as_env(asker, taken))


def _ask_run_as_env(asker: Asker, taken: frozenset[str]) -> str:
    while True:
        name = asker.text(
            "Environment variable that holds its password", default=RUN_AS_PASSWORD_ENV
        )
        if name not in taken:
            return name
        asker.say(
            f"{name} holds an admin login's password. A statement would run as one "
            "account with another's password. Name another variable."
        )


def _ask_store(asker: Asker, answers: Answers) -> Store | None:
    if asker.confirm("Do you have a vault you can write to?", default=True):
        return _ask_vault(asker, answers)
    if any(target.environment == PRODUCTION for target in answers.targets):
        asker.say(NO_VAULT_FOR_PROD)
        return None
    return _ask_file_store(asker, answers)


def _ask_vault(asker: Asker, answers: Answers) -> Store:
    while True:
        kind = asker.choice("Vault type", ("hashicorp", "oci"), default="hashicorp")
        store: Store = _ask_hashicorp(asker) if kind == "hashicorp" else _ask_oci(asker)
        if _store_refused(asker, answers, store):
            continue
        return store


def _store_refused(asker: Asker, answers: Answers, store: Store) -> bool:
    """Whether the loader refuses ``store``, or the template it would propose.

    A store's name is the first part of every secret ref, so a name the ref
    grammar cannot hold, such as one with `#`, is refused here, at the store,
    and not later at an application that cannot be fixed by its own answers.
    """
    try:
        validate_text(render(replace(answers, store=store)))
        parse_secret_ref(default_template(answers.product, store, "acme"))
    except ConfigError as error:
        asker.say(str(error))
        return True
    return False


def _ask_hashicorp(asker: Asker) -> HashicorpStore:
    name = asker.text("A name for the store in this file", default="vault-main")
    addr = asker.text("Vault address, such as https://vault.example.com:8200")
    mount = asker.text("KV mount", default="kv")
    while asker.choice("KV version", ("2", "1"), default="2") != "2":
        asker.say(KV_V1_REFUSED)
    login = asker.choice("How the tool logs in to the vault", HASHICORP_LOGINS, default="token")
    return HashicorpStore(name, addr, mount, login)


def _ask_oci(asker: Asker) -> OciStore:
    name = asker.text("A name for the store in this file", default="vault-oci")
    vault_id = asker.text("Vault OCID")
    compartment_id = asker.text("Compartment OCID for new secrets")
    key_id = asker.text("Key OCID that encrypts them")
    region = asker.text("Region (blank for the login's own)", default="") or None
    login = asker.choice("How the tool logs in to OCI", OCI_LOGINS, default="config_file")
    return OciStore(name, vault_id, compartment_id, key_id, region, login)


def _ask_file_store(asker: Asker, answers: Answers) -> FileStore:
    asker.say(FILE_STORE_CAVEAT)
    while True:
        name = asker.text("A name for the store in this file", default="vault-file")
        addr = _ask_path(asker, "The store's file", default="~/sopuli-file/store.age")
        identity = _ask_path(
            asker, "The age key that opens it", default="~/sopuli-file/identity.txt"
        )
        store = FileStore(name, addr, identity)
        if not _store_refused(asker, answers, store):
            break
    asker.say(
        "compose does not make the key. Make it once, before the first run, and keep "
        f"it readable only by you:\n    mkdir {key_folder(identity)}\n"
        f"    age-keygen -o {identity}\n"
        'The file store needs the file extra:  pip install "sopuli-dba[file]"'
    )
    return store


def _ask_path(asker: Asker, prompt: str, *, default: str) -> str:
    while True:
        path = asker.text(prompt, default=default)
        if path.startswith("~") or _is_absolute(path):
            return path
        asker.say(
            f"{path!r} is relative, so it would name a different file from each "
            "folder you run the tool in. Give an absolute path, or one that starts with ~."
        )


def _is_absolute(path: str) -> bool:
    return PurePosixPath(path).is_absolute() or PureWindowsPath(path).is_absolute()


def _ask_applications(asker: Asker, answers: Answers) -> Answers:
    answers = _ask_application(asker, answers)
    if asker.confirm("Add another application?", default=False):
        answers = _ask_application(asker, answers)
    return answers


def _ask_application(asker: Asker, answers: Answers) -> Answers:
    assert answers.store is not None
    name, template = _ask_application_name(asker, answers)
    while True:
        accounts = _ask_accounts(asker, answers.product)
        trial = _with_application(answers, ApplicationAnswer(name, accounts, template))
        try:
            lines = preview(trial, name)
        except ConfigError as error:
            asker.say(str(error))
            continue
        break
    asker.say("Each password would live here:\n  " + "\n  ".join(lines))
    if asker.confirm(f"Use {template}?", default=True):
        return trial
    while True:
        template = asker.text("Secret template")
        try:
            parse_secret_ref(template)
            trial = _with_application(answers, ApplicationAnswer(name, accounts, template))
            lines = preview(trial, name)
        except ConfigError as error:
            asker.say(str(error))
            continue
        asker.say("Each password would live here:\n  " + "\n  ".join(lines))
        return trial


def _ask_application_name(asker: Asker, answers: Answers) -> tuple[str, str]:
    """An application's name, and the template compose proposes for it.

    The name is checked before the accounts are asked, with a placeholder
    account, so a name the loader refuses is asked again here. Once the name
    passes, a refusal after the accounts is about the accounts, and only they
    are asked again.
    """
    assert answers.store is not None
    used = {application.name for application in answers.applications}
    while True:
        name = asker.text("Application name, such as acme")
        if name in used:
            asker.say(f"An application named {name!r} is already in this file. Give another name.")
            continue
        template = default_template(answers.product, answers.store, name)
        placeholder = PLACEHOLDER_ACCOUNT + ("@%" if answers.product in MYSQL_FAMILY else "")
        try:
            parse_secret_ref(template)
            preview(
                _with_application(answers, ApplicationAnswer(name, (placeholder,), template)), name
            )
        except ConfigError as error:
            asker.say(str(error))
            continue
        return name, template


def _ask_accounts(asker: Asker, product: str) -> tuple[str, ...]:
    hint = ", each as user@host, such as acme_app_user@%" if product in MYSQL_FAMILY else ""
    while True:
        typed = asker.text(f"Its accounts, separated by commas{hint}")
        accounts = tuple(account.strip() for account in typed.split(",") if account.strip())
        twice = sorted({a for a in accounts if accounts.count(a) > 1})
        if accounts and not twice:
            return accounts
        if twice:
            asker.say(f"{', '.join(twice)} is typed twice. Give each account once.")
        else:
            asker.say("Give at least one account.")


def _with_application(answers: Answers, application: ApplicationAnswer) -> Answers:
    return replace(answers, applications=(*answers.applications, application))


def _ask_run_as(asker: Asker, answers: Answers) -> Credential:
    while True:
        taken = frozenset(
            target.admin.password_env or ADMIN_PASSWORD_ENV
            for target in answers.targets
            if target.admin.method == "env"
        ) | {ADMIN_PASSWORD_ENV}
        credential = _ask_credential(asker, answers.product, who="`sql run` login", taken=taken)
        try:
            validate_text(render(replace(answers, run_as=credential)))
        except ConfigError as error:
            asker.say(str(error))
            continue
        return credential
