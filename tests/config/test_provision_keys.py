"""The keys UC-4's `user apply` reads: `roles`, `roles_exact` and Oracle's creation attributes.

Tier 0, pure. The keys belong to an entry, never to an account (C4): an
application entry, a `personal_accounts:` entry, and, for `roles` alone, an
application's override. Fixtures use the fictional vocabulary the provenance
note requires.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from sopuli.config.errors import ConfigError
from sopuli.config.loading import build_config
from sopuli.config.model import Quota, declared_roles
from sopuli.config.schema import SCHEMA_FILENAME, SCHEMA_VERSION

VAULTS: dict[str, Any] = {"vault-dev": {"type": "hashicorp", "addr": "https://v.example.com"}}

ORACLE: dict[str, Any] = {
    "name": "appdb-dev-alpha",
    "type": "oracle",
    "dsn": "db-dev.example.com:1521/ALPHA.pdb.example.com",
    "vault": "vault-dev",
    "labels": {"tier": "app"},
}

CLUSTER: dict[str, Any] = {
    "name": "pg-dev",
    "type": "postgresql",
    "dsn": "pg-dev.example.com:5432",
    "vault": "vault-dev",
}

APPLICATION: dict[str, Any] = {
    "name": "acme",
    "accounts": ["acme_app_user"],
    "secret_template": "acme/{target}/{account}#password",
}


def document(**sections: Any) -> dict[str, Any]:
    return {"version": 1, "vaults": VAULTS, "targets": [ORACLE], **sections}


def application(**keys: Any) -> dict[str, Any]:
    return document(applications=[{**APPLICATION, **keys}])


def personal(**keys: Any) -> dict[str, Any]:
    return document(personal_accounts=[{"accounts": ["dev_alpha"], **keys}])


def refused(doc: dict[str, Any]) -> str:
    with pytest.raises(ConfigError) as caught:
        build_config(doc)
    return str(caught.value)


def test_roles_parse_on_application() -> None:
    config = build_config(application(roles=["acme_app_role"], roles_exact=True))

    entry = config.applications[0]
    assert entry.roles == ("acme_app_role",)
    assert entry.roles_exact is True


def test_roles_parse_on_personal_rule() -> None:
    config = build_config(personal(roles=["acme_read_role"]))

    rule = config.personal_accounts[0]
    assert rule.roles == ("acme_read_role",)
    assert rule.roles_exact is False


def test_roles_on_predicate_rule_allowed() -> None:
    config = build_config(
        document(personal_accounts=[{"profile": "DEV_USERS", "roles": ["acme_read_role"]}])
    )

    assert config.personal_accounts[0].roles == ("acme_read_role",)


@pytest.mark.parametrize("roles", [{}, {"roles": []}])
def test_roles_exact_without_roles_refused(roles: dict[str, Any]) -> None:
    message = refused(application(roles_exact=True, **roles))

    assert "roles_exact" in message
    assert "applications[0]" in message

    message = refused(personal(roles_exact=True, **roles))

    assert "personal_accounts[0]" in message


def test_roles_exact_is_not_an_override_key() -> None:
    message = refused(
        application(
            roles=["acme_app_role"],
            overrides=[{"where": {"tier": "app"}, "roles_exact": True}],
        )
    )

    assert "roles_exact" in message


def test_a_role_written_twice_is_refused() -> None:
    message = refused(application(roles=["acme_app_role", "ACME_APP_ROLE"]))

    assert "duplicate role" in message
    assert "applications[0].roles[1]" in message


def test_roles_exact_role_predicate_not_in_roles_refused() -> None:
    rule = {"role": "DEV_ROLE", "roles": ["acme_read_role"], "roles_exact": True}
    message = refused(document(personal_accounts=[rule]))

    assert "personal_accounts[0].roles_exact" in message
    assert "DEV_ROLE" in message
    assert "add" in message


def test_roles_exact_role_predicate_in_roles_ok() -> None:
    config = build_config(
        document(
            personal_accounts=[
                {"role": "dev_role", "roles": ["acme_read_role", "DEV_ROLE"], "roles_exact": True}
            ]
        )
    )

    assert config.personal_accounts[0].roles_exact is True


def test_roles_exact_with_empty_roles_names_the_empty_roles_rule_first() -> None:
    message = refused(document(personal_accounts=[{"role": "DEV_ROLE", "roles_exact": True}]))

    assert "needs `roles:`" in message


PROFILE_RULE: dict[str, Any] = {"profile": "DEV_USERS", "roles": ["acme_read_role"]}


def policies(profile: str | None) -> dict[str, Any]:
    account = {} if profile is None else {"account": {"profile": profile}}
    return {"personal-standard": account}


def test_profile_predicate_policy_profile_mismatch_refused() -> None:
    message = refused(
        document(
            policies=policies("APP_USERS"),
            personal_accounts=[{**PROFILE_RULE, "policy": "personal-standard"}],
        )
    )

    assert "personal_accounts[0]" in message
    assert "DEV_USERS" in message
    assert "APP_USERS" in message


def test_profile_predicate_policy_profile_mismatch_with_only_a_quota_refused() -> None:
    message = refused(
        document(
            policies=policies("APP_USERS"),
            personal_accounts=[
                {
                    "profile": "DEV_USERS",
                    "policy": "personal-standard",
                    "oracle": {"quota": {"users": "1G"}},
                }
            ],
        )
    )

    assert "personal_accounts[0]" in message
    assert "APP_USERS" in message


def test_the_user_apply_entry_definition() -> None:
    config = build_config(
        document(
            personal_accounts=[
                {"accounts": ["a"]},
                {"accounts": ["b"], "roles": ["r"]},
                {"accounts": ["c"], "oracle": {"default_tablespace": "users"}},
            ]
        )
    )

    assert [rule.is_user_apply_entry for rule in config.personal_accounts] == [False, True, True]


def test_profile_predicate_policy_profile_mismatch_without_roles_loads() -> None:
    config = build_config(
        document(
            policies=policies("APP_USERS"),
            personal_accounts=[{"profile": "DEV_USERS", "policy": "personal-standard"}],
        )
    )

    assert config.personal_accounts[0].roles == ()


def test_profile_predicate_policy_from_defaults_mismatch_refused() -> None:
    message = refused(
        document(
            policies=policies("APP_USERS"),
            defaults={"policy": "personal-standard"},
            personal_accounts=[PROFILE_RULE],
        )
    )

    assert "APP_USERS" in message


def test_profile_predicate_policy_profile_match_ok() -> None:
    config = build_config(
        document(
            policies=policies("dev_users"),
            personal_accounts=[{**PROFILE_RULE, "policy": "personal-standard"}],
        )
    )

    assert config.personal_accounts[0].profile == "DEV_USERS"


def test_profile_predicate_policy_without_profile_ok() -> None:
    config = build_config(
        document(
            policies=policies(None),
            personal_accounts=[{**PROFILE_RULE, "policy": "personal-standard"}],
        )
    )

    assert len(config.personal_accounts) == 1


def test_quota_tablespace_case_duplicate_refused() -> None:
    message = refused(application(oracle={"quota": {"acme_data": "unlimited", "ACME_DATA": "10M"}}))

    assert "duplicate" in message
    assert "ACME_DATA" in message


def test_oracle_attributes_parse_on_application() -> None:
    config = build_config(
        application(
            oracle={
                "container_clause": "ALL",
                "default_tablespace": "acme_data",
                "temporary_tablespace": "temp",
                "quota": {"acme_data": "unlimited", "acme_idx": "500m"},
            }
        )
    )

    oracle = config.applications[0].oracle
    assert oracle.container_clause == "ALL"
    assert oracle.default_tablespace == "acme_data"
    assert oracle.temporary_tablespace == "temp"
    assert oracle.quota == (Quota("acme_data", "unlimited"), Quota("acme_idx", "500m"))


def test_oracle_attributes_parse_on_personal_rule() -> None:
    config = build_config(
        personal(oracle={"default_tablespace": "users", "quota": {"users": "2G"}})
    )

    oracle = config.personal_accounts[0].oracle
    assert oracle.default_tablespace == "users"
    assert oracle.quota == (Quota("users", "2G"),)


def test_a_personal_rule_has_no_container_clause() -> None:
    message = refused(personal(oracle={"container_clause": "ALL"}))

    assert "container_clause" in message


def test_an_override_takes_no_creation_attribute() -> None:
    message = refused(
        application(overrides=[{"where": {"tier": "app"}, "oracle": {"default_tablespace": "x"}}])
    )

    assert "default_tablespace" in message


@pytest.mark.parametrize("limit", ["5 GB", "5GB", "-1", "", "unlimit", "100K", "unlımited"])
def test_quota_limit_rejects_bad_size(limit: str) -> None:
    message = refused(application(oracle={"quota": {"acme_data": limit}}))

    assert "applications[0].oracle.quota.acme_data" in message


@pytest.mark.parametrize("limit", ["unlimited", "UNLIMITED", "100", "100K", "5m", "1T"])
def test_quota_limit_accepts_a_size(limit: str) -> None:
    config = build_config(application(oracle={"quota": {"acme_data": limit}}))

    assert config.applications[0].oracle.quota == (Quota("acme_data", limit),)


def test_a_quota_limit_must_be_text() -> None:
    message = refused(application(oracle={"quota": {"acme_data": 100}}))

    assert "applications[0].oracle.quota.acme_data" in message


def test_oracle_attributes_refused_on_postgresql_binding() -> None:
    message = refused(
        document(
            targets=[CLUSTER],
            applications=[{**APPLICATION, "oracle": {"default_tablespace": "acme_data"}}],
        )
    )

    assert "default_tablespace" in message
    assert "'pg-dev'" in message
    assert "applications[0].oracle.default_tablespace" in message


def test_a_personal_rules_oracle_attributes_are_refused_on_a_postgresql_target() -> None:
    message = refused(
        document(
            targets=[CLUSTER],
            personal_accounts=[{"accounts": ["dev_alpha"], "oracle": {"quota": {"u": "1G"}}}],
        )
    )

    assert "quota" in message
    assert "'pg-dev'" in message
    assert "personal_accounts[0].oracle.quota" in message


def test_oracle_attributes_on_oracle_beside_a_cluster_are_fine() -> None:
    config = build_config(
        document(
            targets=[ORACLE, CLUSTER],
            applications=[
                {
                    **APPLICATION,
                    "targets": ["appdb-dev-alpha"],
                    "oracle": {"default_tablespace": "acme_data"},
                }
            ],
        )
    )

    assert config.applications[0].oracle.default_tablespace == "acme_data"


def test_roles_load_on_a_postgresql_binding() -> None:
    config = build_config(
        document(targets=[CLUSTER], applications=[{**APPLICATION, "roles": ["acme_app_role"]}])
    )

    assert config.applications[0].roles == ("acme_app_role",)


MYSQL_SERVER = {
    "name": "my-dev",
    "type": "mysql",
    "dsn": "my-dev.example.com:3306",
    "vault": "vault-dev",
}

#: An application on MySQL: the account names its host, so it is a field
#: name, after the `#`, where a `%` may stand.
MYSQL_APPLICATION: dict[str, Any] = {
    **APPLICATION,
    "accounts": ["acme_app_user@%"],
    "secret_template": "acme/{target}#{account}",
}


def test_roles_load_on_a_mysql_binding_named_as_user_at_host() -> None:
    """#1776: a MySQL role is an account, so it names its host."""
    config = build_config(
        document(
            targets=[MYSQL_SERVER],
            applications=[{**MYSQL_APPLICATION, "roles": ["acme_read_role@%"]}],
        )
    )

    assert config.applications[0].roles == ("acme_read_role@%",)


def test_a_bare_role_name_is_refused_on_a_mysql_binding() -> None:
    """As a `role:` rule's is (#1225): `acme_read_role` could be any of the
    role's hosts."""
    message = refused(
        document(
            targets=[MYSQL_SERVER],
            applications=[{**MYSQL_APPLICATION, "roles": ["acme_read_role"]}],
        )
    )

    assert "applications[0].roles[0]" in message
    assert "'acme_read_role'" in message
    assert "must name its host as user@host" in message


def test_a_bare_role_name_in_an_override_is_refused_on_a_mysql_target() -> None:
    override = {"where": {"tier": "db"}, "roles": ["acme_read_role@%", "acme_ops_role"]}
    message = refused(
        document(
            targets=[{**MYSQL_SERVER, "labels": {"tier": "db"}}],
            applications=[{**MYSQL_APPLICATION, "overrides": [override]}],
        )
    )

    assert "applications[0].overrides[0].roles[1]" in message
    assert "'acme_ops_role'" in message


def test_roles_are_refused_on_a_mariadb_binding() -> None:
    server = {"name": "maria-dev", "type": "mariadb", "dsn": "maria-dev.example.com:3306"}
    message = refused(
        document(
            targets=[{**server, "vault": "vault-dev"}],
            applications=[{**APPLICATION, "accounts": ["acme_app_user@%"], "roles": ["r"]}],
        )
    )

    assert "applications[0].roles" in message
    assert "'maria-dev'" in message
    assert "MySQL, Oracle and PostgreSQL only" in message


def test_a_personal_rules_roles_load_on_a_postgresql_target() -> None:
    config = build_config(
        document(
            targets=[CLUSTER],
            personal_accounts=[{"accounts": ["dev_alpha"], "roles": ["acme_read_role"]}],
        )
    )

    assert config.personal_accounts[0].roles == ("acme_read_role",)


PERSONAL_MYSQL = {
    "name": "my-dev",
    "type": "mysql",
    "dsn": "my-dev.example.com:3306",
    "vault": "vault-dev",
}


def test_a_personal_rules_roles_load_on_a_mysql_target() -> None:
    config = build_config(
        document(
            targets=[PERSONAL_MYSQL],
            personal_accounts=[{"accounts": ["dev_alpha@%"], "roles": ["acme_read_role@%"]}],
        )
    )

    assert config.personal_accounts[0].roles == ("acme_read_role@%",)


def test_a_personal_rules_role_without_a_host_is_refused_on_a_mysql_target() -> None:
    """A MySQL role is an account, so it names its host (UC-4 §7.3)."""
    message = refused(
        document(
            targets=[PERSONAL_MYSQL],
            personal_accounts=[{"accounts": ["dev_alpha@%"], "roles": ["acme_read_role"]}],
        )
    )

    assert "personal_accounts[0].roles[0]" in message
    assert "a personal account rule's `roles`" in message
    assert "`acme_read_role@%`" in message


def test_a_personal_rules_roles_are_refused_on_a_mariadb_target() -> None:
    message = refused(
        document(
            targets=[{**PERSONAL_MYSQL, "type": "mariadb"}],
            personal_accounts=[{"accounts": ["dev_alpha@%"], "roles": ["acme_read_role"]}],
        )
    )

    assert "personal_accounts[0].roles" in message
    assert "'my-dev'" in message
    assert "MySQL, Oracle and PostgreSQL only" in message


def test_an_override_roles_load_on_a_postgresql_target() -> None:
    override = {"where": {"tier": "db"}, "roles": ["acme_app_role"]}
    config = build_config(
        document(
            targets=[{**CLUSTER, "labels": {"tier": "db"}}],
            applications=[{**APPLICATION, "overrides": [override]}],
        )
    )

    assert config.applications[0].overrides[0].roles == ("acme_app_role",)


def test_roles_on_oracle_beside_a_cluster_are_fine() -> None:
    config = build_config(
        document(
            targets=[ORACLE, CLUSTER],
            applications=[
                {**APPLICATION, "targets": ["appdb-dev-alpha"], "roles": ["acme_app_role"]}
            ],
        )
    )

    assert config.applications[0].roles == ("acme_app_role",)


def test_an_override_cannot_empty_roles() -> None:
    message = refused(
        application(
            roles=["acme_app_role"],
            roles_exact=True,
            overrides=[{"where": {"tier": "app"}, "roles": []}],
        )
    )

    assert "applications[0].overrides[0].roles" in message
    assert "every role" in message


@pytest.mark.parametrize("key", [None, ""])
def test_a_quota_tablespace_name_must_not_be_empty(key: str | None) -> None:
    message = refused(application(oracle={"quota": {key: "10M"}}))

    assert "applications[0].oracle.quota" in message


def test_the_schema_requires_a_quota_tablespace_name() -> None:
    path = Path(__file__).resolve().parents[2] / "docs" / "schemas" / SCHEMA_FILENAME
    schema = json.loads(path.read_text(encoding="utf-8"))

    assert schema["$defs"]["oracle_options"]["properties"]["quota"]["propertyNames"] == {
        "minLength": 1
    }


def test_the_inline_form_takes_roles() -> None:
    config = build_config(
        {
            "version": 1,
            "vaults": VAULTS,
            "targets": [ORACLE],
            "accounts": ["acme_app_user"],
            "secret_template": "acme/{target}/{account}#password",
            "roles": ["acme_app_role"],
            "roles_exact": True,
        }
    )

    assert config.applications[0].roles == ("acme_app_role",)
    assert config.applications[0].roles_exact is True


def test_declared_roles_for_an_application_account() -> None:
    config = build_config(application(roles=["acme_app_role", "Acme_Read"], roles_exact=True))

    roles, exact = declared_roles(config, "ACME_APP_USER", "appdb-dev-alpha")

    assert roles == frozenset({"ACME_APP_ROLE", "ACME_READ"})
    assert exact is True


def test_declared_roles_for_a_personal_account() -> None:
    config = build_config(personal(roles=["acme_read_role"]))

    assert declared_roles(config, "dev_alpha", "appdb-dev-alpha") == (
        frozenset({"ACME_READ_ROLE"}),
        False,
    )


def test_declared_roles_override_replaces() -> None:
    config = build_config(
        application(
            roles=["acme_app_role", "acme_read_role"],
            roles_exact=True,
            overrides=[{"where": {"tier": "app"}, "roles": ["acme_other_role"]}],
        )
    )

    roles, exact = declared_roles(config, "acme_app_user", "appdb-dev-alpha")

    assert roles == frozenset({"ACME_OTHER_ROLE"})
    assert exact is True


def test_an_override_that_does_not_match_leaves_the_entrys_roles() -> None:
    config = build_config(
        application(
            roles=["acme_app_role"],
            overrides=[{"where": {"tier": "batch"}, "roles": ["acme_other_role"]}],
        )
    )

    assert declared_roles(config, "acme_app_user", "appdb-dev-alpha")[0] == frozenset(
        {"ACME_APP_ROLE"}
    )


def test_declared_roles_for_an_account_the_config_does_not_declare() -> None:
    config = build_config(application(roles=["acme_app_role"]))

    assert declared_roles(config, "stranger", "appdb-dev-alpha") == (frozenset(), False)


def test_declared_roles_on_a_target_the_entry_does_not_bind() -> None:
    other = {**ORACLE, "name": "appdb-dev-beta"}
    config = build_config(
        document(
            targets=[ORACLE, other],
            applications=[
                {**APPLICATION, "targets": ["appdb-dev-beta"], "roles": ["acme_app_role"]}
            ],
        )
    )

    assert declared_roles(config, "acme_app_user", "appdb-dev-alpha") == (frozenset(), False)


def test_schema_5_7_validates_samples() -> None:
    assert SCHEMA_VERSION == "5.7"
    path = Path(__file__).resolve().parents[2] / "docs" / "schemas" / SCHEMA_FILENAME
    validator = Draft202012Validator(json.loads(path.read_text(encoding="utf-8")))
    sample = {
        "version": 1,
        "applications": [
            {
                "name": "acme",
                "accounts": ["acme_app_user"],
                "secret_template": "acme/{target}/{account}#password",
                "roles": ["acme_app_role"],
                "roles_exact": True,
                "oracle": {
                    "default_tablespace": "acme_data",
                    "temporary_tablespace": "temp",
                    "quota": {"acme_data": "unlimited"},
                },
                "overrides": [{"where": {"tier": "app"}, "roles": ["acme_other_role"]}],
            }
        ],
        "personal_accounts": [
            {
                "accounts": ["dev_alpha"],
                "roles": ["acme_read_role"],
                "oracle": {"quota": {"users": "500M"}},
            }
        ],
    }

    assert [error.message for error in validator.iter_errors(sample)] == []

    bad = {
        "version": 1,
        "applications": [
            {"name": "acme", "accounts": ["a"], "oracle": {"quota": {"t": "5 GB"}}},
        ],
    }
    assert list(validator.iter_errors(bad))
    override = {"where": {"x": "y"}, "roles_exact": True}
    on_override = {
        "version": 1,
        "applications": [{"name": "acme", "accounts": ["a"], "overrides": [override]}],
    }
    assert list(validator.iter_errors(on_override))
