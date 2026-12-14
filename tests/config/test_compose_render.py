"""``config compose``'s renderer: answers in, a commented config out.

Tier 0, pure: no file and no prompt. Every rendered text goes through
:func:`validate_text`, which is the loader's own validation, so a snippet that
falls out of step with the schema fails here rather than in a DBA's first run.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import PurePosixPath

import pytest

from sopuli.config.compose import (
    TLS_NO_VERIFY,
    TLS_NONE,
    Answers,
    ApplicationAnswer,
    Credential,
    FileStore,
    HashicorpStore,
    OciStore,
    Store,
    TargetAnswer,
    default_template,
    next_steps,
    preview,
    render,
    validate_text,
)
from sopuli.config.products import TlsSetting, tls_setting

PRODUCTS = ("oracle", "postgresql", "mysql", "mariadb", "mssql")

DSNS = {
    "oracle": "{host}:1521/ALPHA",
    "postgresql": "{host}:5432",
    "mysql": "{host}:3306",
    "mariadb": "{host}:3306",
    "mssql": "{host}:1433",
}


def dev_target(product: str, name: str = "dev-alpha") -> TargetAnswer:
    return TargetAnswer(
        name=name,
        environment="dev",
        dsn=DSNS[product].format(host="db-dev.example.com"),
        admin=Credential("env", username="sopuli_svc"),
    )


def prod_target(product: str, name: str = "prod-alpha") -> TargetAnswer:
    return TargetAnswer(
        name=name,
        environment="prod",
        dsn=DSNS[product].format(host="db-prod.example.com"),
        admin=Credential("env", username="sopuli_svc"),
    )


RUN_AS = Credential("env", username="dba_alpha", password_env="SOPULI_RUN_AS_PASSWORD")


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("with_run_as", [False, True])
def test_targets_only_validates(product: str, with_run_as: bool) -> None:
    answers = Answers(
        product=product,
        targets=(dev_target(product), prod_target(product)),
        run_as=RUN_AS if with_run_as else None,
    )

    config = validate_text(render(answers))

    assert [target.name for target in config.targets] == ["dev-alpha", "prod-alpha"]
    assert config.warnings == ()


@pytest.mark.parametrize("method", ["prompt", "keyring"])
def test_other_admin_sources_validate(method: str) -> None:
    entry = "db-admin" if method == "keyring" else None
    admin = Credential(method, username="sopuli_svc", entry=entry)
    target = replace(dev_target("postgresql"), admin=admin)

    config = validate_text(render(Answers("postgresql", (target,))))

    assert config.targets[0].name == "dev-alpha"


def test_oracle_wallet_admin_has_no_username() -> None:
    target = replace(dev_target("oracle"), dsn="ALPHA_DEV", admin=Credential("external"))

    text = render(Answers("oracle", (target,)))

    assert "admin: { auth: { method: external } }" in text
    validate_text(text)


def test_run_as_is_written_under_defaults() -> None:
    text = render(Answers("oracle", (dev_target("oracle"),), run_as=RUN_AS))

    config = validate_text(text)

    assert "defaults:" in text
    assert config.defaults.run_as is not None


def test_oracle_scope_is_written_when_given() -> None:
    target = replace(dev_target("oracle"), oracle_scope="pdb", oracle_container="ALPHA")

    text = render(Answers("oracle", (target,)))

    assert 'oracle: { scope: pdb, container: "ALPHA" }' in text
    validate_text(text)


def test_no_oracle_block_when_scope_is_not_given() -> None:
    text = render(Answers("oracle", (dev_target("oracle"),)))

    assert "oracle: {" not in text


def test_no_schema_line_and_pointers_present() -> None:
    text = render(Answers("oracle", (dev_target("oracle"),)))

    assert "yaml-language-server" not in text
    for pointer in (
        "personal-accounts.yaml",
        "safety-hardened.yaml",
        "target-sets.yaml",
        "user apply",
    ):
        assert pointer in text


def test_text_is_lf_and_ends_with_a_newline() -> None:
    text = render(Answers("oracle", (dev_target("oracle"),)))

    assert "\r" not in text
    assert text.endswith("\n")


def test_a_value_that_needs_quoting_survives() -> None:
    # A name with a YAML indicator and a quote must come back as typed, not
    # as YAML syntax.
    target = replace(dev_target("postgresql"), environment='dev: "x" #1')

    config = validate_text(render(Answers("postgresql", (target,))))

    assert config.targets[0].environment == 'dev: "x" #1'


# --- Task 3: stores, applications, templates, preview ----------------------

ACCOUNTS = {"acme": "acme_app_user", "acme_batch": "acme_batch_user"}
MYSQL_FAMILY = ("mysql", "mariadb")


def hashicorp() -> HashicorpStore:
    return HashicorpStore(
        name="vault-main", addr="https://vault.example.com:8200", mount="kv", auth_method="token"
    )


def oci() -> OciStore:
    return OciStore(
        name="vault-oci",
        vault_id="ocid1.vault.oc1.eu-frankfurt-1.exampleuniqueid",
        compartment_id="ocid1.compartment.oc1..exampleuniqueid",
        key_id="ocid1.key.oc1.eu-frankfurt-1.exampleuniqueid",
        region=None,
        auth_method="config_file",
    )


def file_store() -> FileStore:
    return FileStore(
        name="vault-file", addr="~/sopuli-file/store.age", identity="~/sopuli-file/identity.txt"
    )


def app(product: str, store: Store, name: str, *, accounts: int = 1) -> ApplicationAnswer:
    host = "@%" if product in MYSQL_FAMILY else ""
    names = (ACCOUNTS[name], ACCOUNTS[name].replace("_user", "_ro_user"))[:accounts]
    return ApplicationAnswer(
        name, tuple(n + host for n in names), default_template(product, store, name)
    )


STORES = (hashicorp(), oci(), file_store())


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("store", STORES, ids=["hashicorp", "oci", "file"])
@pytest.mark.parametrize("with_run_as", [False, True])
@pytest.mark.parametrize("two_apps", [False, True])
def test_every_combination_validates(
    product: str, store: Store, with_run_as: bool, two_apps: bool
) -> None:
    if isinstance(store, FileStore):
        # A file store is never offered beside a `prod` target.
        targets: tuple[TargetAnswer, ...] = (dev_target(product),)
    else:
        targets = (dev_target(product), prod_target(product))
    names = ("acme", "acme_batch") if two_apps else ("acme",)
    answers = Answers(
        product,
        targets,
        run_as=RUN_AS if with_run_as else None,
        store=store,
        # Two accounts each: they share one document, so each needs its own
        # place to stage (01-configuration.md, the stage collision rule).
        applications=tuple(app(product, store, name, accounts=2) for name in names),
    )

    config = validate_text(render(answers))

    # The config layer's own warnings. An install warning (W003, a backend
    # this machine cannot serve) is the CLI's, not build_config's.
    assert config.warnings == ()
    assert len(config.bindings) == len(targets) * len(names) * 2


def test_file_store_block() -> None:
    store = file_store()

    text = render(
        Answers(
            "oracle",
            (dev_target("oracle"),),
            store=store,
            applications=(app("oracle", store, "acme"),),
        )
    )

    for line in ("type: file", "non_production: true", "locking: advisory-only", "age-keygen"):
        assert line in text


def test_hashicorp_block_is_kv_version_2() -> None:
    store = hashicorp()

    text = render(
        Answers(
            "oracle",
            (dev_target("oracle"),),
            store=store,
            applications=(app("oracle", store, "acme"),),
        )
    )

    assert "kv_version: 2" in text


def test_default_template_per_product_and_store() -> None:
    assert (
        default_template("oracle", hashicorp(), "acme")
        == "vault-main:acme/{env}/db#passwords/{account}"
    )
    assert (
        default_template("postgresql", file_store(), "acme")
        == "vault-file:acme/{env}/db#passwords/{account}"
    )
    assert (
        default_template("mysql", hashicorp(), "acme")
        == "vault-main:acme/{env}/{host}#passwords/{user}"
    )
    assert (
        default_template("oracle", oci(), "acme") == "vault-oci:acme-{env}-db#passwords/{account}"
    )
    assert (
        default_template("mariadb", oci(), "acme") == "vault-oci:acme-{env}-{host}#passwords/{user}"
    )


def test_preview_names_shared_targets() -> None:
    store = hashicorp()
    answers = Answers(
        "oracle",
        (dev_target("oracle", "dev-alpha"), dev_target("oracle", "dev-beta")),
        store=store,
        applications=(app("oracle", store, "acme"),),
    )

    lines = preview(answers, "acme")

    assert "dev-alpha and dev-beta share this password" in lines
    assert any("vault-main:acme/dev/db#passwords/acme_app_user" in line for line in lines)


def test_preview_keeps_each_accounts_password_apart() -> None:
    # Two accounts share one document; each has its own password in it.
    store = hashicorp()
    answers = Answers(
        "oracle",
        (dev_target("oracle", "dev-alpha"), dev_target("oracle", "dev-beta")),
        store=store,
        applications=(app("oracle", store, "acme", accounts=2),),
    )

    lines = preview(answers, "acme")

    assert any(line.endswith("vault-main:acme/dev/db#passwords/acme_app_user") for line in lines)
    assert any(line.endswith("vault-main:acme/dev/db#passwords/acme_app_ro_user") for line in lines)
    assert lines.count("dev-alpha and dev-beta share this password") == 2


def test_preview_names_three_shared_targets_with_commas() -> None:
    store = hashicorp()
    targets = tuple(dev_target("oracle", f"dev-{n}") for n in ("alpha", "beta", "gamma"))
    answers = Answers("oracle", targets, store=store, applications=(app("oracle", store, "acme"),))

    lines = preview(answers, "acme")

    assert "dev-alpha, dev-beta and dev-gamma share this password" in lines


def test_preview_says_nothing_about_sharing_across_environments() -> None:
    store = hashicorp()
    answers = Answers(
        "oracle",
        (dev_target("oracle"), prod_target("oracle")),
        store=store,
        applications=(app("oracle", store, "acme"),),
    )

    lines = preview(answers, "acme")

    assert not any("share this password" in line for line in lines)


@pytest.mark.parametrize(
    ("entry", "shown"),
    [
        ("sopuli/db-admin", "sopuli keyring set sopuli/db-admin"),
        # Single quotes: bash and PowerShell both read them literally.
        ("acme dev admin", "sopuli keyring set 'acme dev admin'"),
        ("acme $dev", "sopuli keyring set 'acme $dev'"),
        # The shell strips quotes, so click would still read `-acme` as an
        # option: `--` ends the options instead.
        ("-acme", "sopuli keyring set -- -acme"),
        # A bare leading `@` is splatting in PowerShell.
        ("@admin", "sopuli keyring set '@admin'"),
        ("acme@dev", "sopuli keyring set acme@dev"),
    ],
)
def test_the_keyring_command_is_quoted_only_when_it_must_be(entry: str, shown: str) -> None:
    # #1869: printed unquoted, an entry with a space was a command that did
    # not work as shown.
    target = replace(
        dev_target("postgresql"),
        admin=Credential("keyring", username="sopuli_svc", entry=entry),
    )
    answers = Answers("postgresql", (target,))

    steps = "\n".join(next_steps(answers, PurePosixPath("/x/sopuli.yaml")))

    assert f"`{shown}`" in steps


# --- TLS (#1870) ------------------------------------------------------------

TLS_PRODUCTS = ("postgresql", "mysql", "mariadb", "mssql")
CA_PRODUCTS = ("postgresql", "mysql", "mariadb")


def _tls(text: str) -> TlsSetting:
    setting = tls_setting(validate_text(text).expanded_targets[0])
    assert setting is not None
    return setting


def _w058(text: str) -> list[str]:
    return [w.code for w in validate_text(text).warnings if w.code == "SOPULI-W058"]


@pytest.mark.parametrize("product", TLS_PRODUCTS)
def test_the_default_writes_no_tls_setting(product: str) -> None:
    text = render(Answers(product, (dev_target(product),)))

    assert _tls(text).verifies
    assert _w058(text) == []
    assert "TLS" not in text


@pytest.mark.parametrize("product", CA_PRODUCTS)
def test_a_ca_file_keeps_verification_on(product: str) -> None:
    target = replace(dev_target(product), ca_file="/etc/pki/acme-ca.pem")

    text = render(Answers(product, (target,)))

    assert _tls(text).verifies
    assert '"/etc/pki/acme-ca.pem"' in text
    assert _w058(text) == []


@pytest.mark.parametrize("product", TLS_PRODUCTS)
def test_encrypt_only_does_not_verify_and_says_so(product: str) -> None:
    target = replace(dev_target(product), tls=TLS_NO_VERIFY)

    text = render(Answers(product, (target,)))

    setting = _tls(text)
    assert not setting.verifies
    assert not setting.never_encrypts
    assert _w058(text) == ["SOPULI-W058"]
    assert "does not check the server's certificate" in text
    assert "SOPULI-W058" in text


@pytest.mark.parametrize("product", TLS_PRODUCTS)
def test_no_tls_does_not_encrypt_and_says_so(product: str) -> None:
    target = replace(dev_target(product), tls=TLS_NONE)

    text = render(Answers(product, (target,)))

    assert _tls(text).never_encrypts
    assert _w058(text) == ["SOPULI-W058"]
    assert "not encrypted" in text
    assert "require_encryption" in text


def test_no_tls_on_sql_server_names_the_seen_reset() -> None:
    # #1538: a seen reset sends the password, which a value cannot carry.
    target = replace(dev_target("mssql"), tls=TLS_NONE)

    assert "sends the password itself" in render(Answers("mssql", (target,)))


@pytest.mark.parametrize("tls", [TLS_NO_VERIFY, TLS_NONE])
@pytest.mark.parametrize("product", ["mysql", "mariadb", "mssql"])
def test_a_weak_mode_says_an_impostor_gets_the_login_password(product: str, tls: str) -> None:
    # Review of #1879: a server nobody verified can ask for the password in
    # clear (MySQL's caching_sha2 full login, an auth switch to
    # mysql_clear_password) or read SQL Server's LOGIN7 packet.
    target = replace(dev_target(product), tls=tls)

    assert "the admin login's password" in render(Answers(product, (target,)))


@pytest.mark.parametrize("tls", [TLS_NO_VERIFY, TLS_NONE])
def test_postgresql_claims_no_login_exposure(tls: str) -> None:
    # The driver pins `require_auth` to SCRAM, which never sends the password.
    target = replace(dev_target("postgresql"), tls=tls)

    text = render(Answers("postgresql", (target,)))

    assert "the admin login's password" not in text
    assert "sends the password itself" not in text


def test_a_weak_mode_is_written_only_on_its_own_target() -> None:
    weak = replace(dev_target("postgresql"), tls=TLS_NONE)

    text = render(Answers("postgresql", (weak, prod_target("postgresql"))))

    config = validate_text(text)
    settings = [tls_setting(expanded) for expanded in config.expanded_targets]
    assert [s.verifies for s in settings if s is not None] == [False, True]
