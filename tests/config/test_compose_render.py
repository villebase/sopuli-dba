"""``config compose``'s renderer: answers in, a commented config out.

Tier 0, pure: no file and no prompt. Every rendered text goes through
:func:`validate_text`, which is the loader's own validation, so a snippet that
falls out of step with the schema fails here rather than in a DBA's first run.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from sopuli.config.compose import Answers, Credential, TargetAnswer, render, validate_text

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
