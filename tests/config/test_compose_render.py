"""``config compose``'s renderer: answers in, a commented config out.

Tier 0, pure: no file and no prompt. Every rendered text goes through
:func:`validate_text`, which is the loader's own validation, so a snippet that
falls out of step with the schema fails here rather than in a DBA's first run.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from sopuli.config.compose import (
    Answers,
    ApplicationAnswer,
    Credential,
    FileStore,
    HashicorpStore,
    OciStore,
    Store,
    TargetAnswer,
    default_template,
    preview,
    render,
    validate_text,
)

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


def app(product: str, store: Store, name: str) -> ApplicationAnswer:
    account = ACCOUNTS[name] + ("@%" if product in MYSQL_FAMILY else "")
    return ApplicationAnswer(name, (account,), default_template(product, store, name))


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
        applications=tuple(app(product, store, name) for name in names),
    )

    config = validate_text(render(answers))

    # The config layer's own warnings. An install warning (W003, a backend
    # this machine cannot serve) is the CLI's, not build_config's.
    assert config.warnings == ()
    assert len(config.bindings) == len(targets) * len(names)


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
    assert default_template("oracle", hashicorp(), "acme") == "vault-main:acme/{env}/db#{account}"
    assert (
        default_template("postgresql", file_store(), "acme") == "vault-file:acme/{env}/db#{account}"
    )
    assert default_template("mysql", hashicorp(), "acme") == "vault-main:acme/{env}/{host}#{user}"
    assert default_template("oracle", oci(), "acme") == "vault-oci:acme-{env}-db#{account}"
    assert default_template("mariadb", oci(), "acme") == "vault-oci:acme-{env}-{host}#{user}"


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
    assert any("vault-main:acme/dev/db#acme_app_user" in line for line in lines)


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
