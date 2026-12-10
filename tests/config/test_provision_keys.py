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
from sopuli.config.personal_accounts import build_personal_accounts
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


MARIADB_SERVER: dict[str, Any] = {
    "name": "maria-dev",
    "type": "mariadb",
    "dsn": "maria-dev.example.com:3306",
    "vault": "vault-dev",
}


def mariadb(**keys: Any) -> dict[str, Any]:
    return document(targets=[MARIADB_SERVER], applications=[{**MYSQL_APPLICATION, **keys}])


def test_roles_and_the_plugin_load_on_a_mariadb_binding() -> None:
    """#1788: a MariaDB role is named alone, and the entry names the plugin
    a create uses (UC-4 §7.4)."""
    config = build_config(mariadb(roles=["acme_read_role"], mariadb={"plugin": "ed25519"}))

    assert config.applications[0].roles == ("acme_read_role",)
    assert config.applications[0].mariadb.plugin == "ed25519"


def test_a_role_with_a_host_is_refused_on_a_mariadb_binding() -> None:
    """A MariaDB role has no host (TG7): `acme_read_role@%` would match none."""
    message = refused(mariadb(roles=["acme_read_role@%"]))

    assert "applications[0].roles[0]" in message
    assert "application 'acme''s `roles` declares 'acme_read_role@%'" in message
    assert "a MariaDB role has none" in message
    assert "as `acme_read_role`" in message


def test_a_role_with_a_host_in_an_override_is_refused_on_a_mariadb_target() -> None:
    override = {"where": {"tier": "db"}, "roles": ["acme_read_role", "acme_ops_role@%"]}
    message = refused(
        document(
            targets=[{**MARIADB_SERVER, "labels": {"tier": "db"}}],
            applications=[{**MYSQL_APPLICATION, "overrides": [override]}],
        )
    )

    assert "applications[0].overrides[0].roles[1]" in message


def test_a_plugin_user_apply_cannot_compute_is_refused() -> None:
    message = refused(mariadb(mariadb={"plugin": "unix_socket"}))

    assert "applications[0].mariadb.plugin" in message
    assert "'unix_socket'" in message
    assert "mysql_native_password, ed25519" in message


def test_an_unknown_key_in_the_mariadb_block_is_refused() -> None:
    message = refused(mariadb(mariadb={"plugins": "ed25519"}))

    assert "applications[0].mariadb" in message
    assert "plugins" in message


def test_the_plugin_is_refused_on_another_products_target() -> None:
    """It would load and do nothing, as Oracle's tablespaces would elsewhere."""
    message = refused(application(mariadb={"plugin": "ed25519"}))

    assert "applications[0].mariadb.plugin" in message
    assert "application 'acme' sets `mariadb: plugin`" in message
    assert "Oracle target 'appdb-dev-alpha'" in message


MSSQL_SERVER: dict[str, Any] = {
    "name": "ms-dev",
    "type": "mssql",
    "dsn": "ms-dev.example.com:1433",
    "vault": "vault-dev",
}


def mssql(**keys: Any) -> dict[str, Any]:
    return document(targets=[MSSQL_SERVER], applications=[{**APPLICATION, **keys}])


def test_roles_databases_and_flags_load_on_a_sql_server_binding() -> None:
    """#1794: a role is granted in each listed database (UC-4 §7.5)."""
    config = build_config(
        mssql(
            roles=["acme_read_role"],
            mssql={"databases": ["acme", "acme_hist"], "check_expiration": True},
        )
    )

    options = config.applications[0].mssql
    assert options.databases == ("acme", "acme_hist")
    assert (options.policy, options.expiration) == (True, True)


def test_the_flags_default_to_the_servers() -> None:
    options = build_config(mssql(mssql={"databases": ["acme"]})).applications[0].mssql
    assert (options.policy, options.expiration) == (True, False)


def test_roles_without_databases_are_refused_on_sql_server() -> None:
    """Without a database a role would be granted nowhere (#1790, S-C)."""
    message = refused(mssql(roles=["acme_read_role"]))

    assert "applications[0].mssql.databases" in message
    assert "lists no `mssql: databases`" in message


@pytest.mark.parametrize(
    ("databases", "said"),
    [
        (["acme.hist"], "with a `.`"),
        (["acme", "ACME"], "twice"),
        ([" acme"], "starts or ends with a space"),
    ],
)
def test_a_database_user_apply_cannot_address_is_refused(databases: list[str], said: str) -> None:
    message = refused(mssql(mssql={"databases": databases}))

    assert "applications[0].mssql.databases[" in message
    assert said in message


def test_expiration_without_the_policy_is_refused() -> None:
    """The server keeps expiration only with the policy on (#1809)."""
    message = refused(
        mssql(mssql={"databases": ["acme"], "check_policy": False, "check_expiration": True})
    )

    assert "applications[0].mssql.check_expiration" in message


def test_the_mssql_block_is_refused_on_another_products_target() -> None:
    message = refused(application(mssql={"databases": ["acme"]}))

    assert "applications[0].mssql" in message
    assert "application 'acme' sets `mssql:`" in message
    assert "Oracle target 'appdb-dev-alpha'" in message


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


PERSONAL_MARIADB = {**PERSONAL_MYSQL, "name": "maria-dev", "type": "mariadb"}


def personal_mariadb(**keys: Any) -> dict[str, Any]:
    return document(
        targets=[PERSONAL_MARIADB],
        personal_accounts=[{"accounts": ["dev_alpha@%"], **keys}],
    )


def test_a_personal_rules_roles_and_plugin_load_on_a_mariadb_target() -> None:
    config = build_config(personal_mariadb(roles=["dev_read_role"], mariadb={"plugin": "ed25519"}))

    rule = config.personal_accounts[0]
    assert rule.roles == ("dev_read_role",)
    assert rule.mariadb.plugin == "ed25519"
    assert rule.is_user_apply_entry


def test_a_personal_rule_with_only_a_plugin_is_a_user_apply_entry() -> None:
    """The plugin is a creation attribute, as Oracle's tablespaces are (UC-4 §3)."""
    config = build_config(personal_mariadb(mariadb={"plugin": "mysql_native_password"}))

    assert config.personal_accounts[0].is_user_apply_entry


@pytest.mark.parametrize("predicate", [{"role": "dev_hand_role"}, {"profile": "default"}])
def test_a_plugin_on_a_predicate_entry_is_refused(predicate: dict[str, str]) -> None:
    """A predicate entry creates no account, so a plugin there would do nothing."""
    message = refused(
        document(
            targets=[PERSONAL_MARIADB],
            personal_accounts=[{**predicate, "mariadb": {"plugin": "ed25519"}}],
        )
    )

    assert "personal_accounts[0].mariadb.plugin" in message
    assert f"declared by `{next(iter(predicate))}:`" in message
    assert "creates no account" in message


def test_a_personal_rules_role_with_a_host_is_refused_on_a_mariadb_target() -> None:
    """A MariaDB role has no host (UC-4 §7.4)."""
    message = refused(personal_mariadb(roles=["dev_read_role@%"]))

    assert "personal_accounts[0].roles[0]" in message
    assert "a personal account rule's `roles`" in message
    assert "`dev_read_role`" in message


def test_an_unknown_plugin_on_a_personal_rule_is_refused() -> None:
    message = refused(personal_mariadb(mariadb={"plugin": "unix_socket"}))

    assert "personal_accounts[0].mariadb.plugin" in message


def test_a_personal_rules_plugin_is_refused_on_a_mysql_target() -> None:
    message = refused(
        document(
            targets=[PERSONAL_MYSQL],
            personal_accounts=[{"accounts": ["dev_alpha@%"], "mariadb": {"plugin": "ed25519"}}],
        )
    )

    assert "personal_accounts[0].mariadb.plugin" in message
    assert "a personal account rule sets `mariadb: plugin`" in message
    assert "'my-dev'" in message


def personal_mssql(**keys: Any) -> dict[str, Any]:
    return document(
        targets=[MSSQL_SERVER],
        personal_accounts=[{"accounts": ["dev_alpha"], **keys}],
    )


def test_a_personal_rules_mssql_block_parses_as_an_application_entrys() -> None:
    """UC-4 §7.5: the same keys and checks as on an application entry."""
    rules = build_personal_accounts(
        personal_mssql(mssql={"databases": ["acme"], "check_expiration": True})
    )

    options = rules[0].mssql
    assert options.databases == ("acme",)
    assert (options.policy, options.expiration) == (True, True)
    assert rules[0].is_user_apply_entry


@pytest.mark.parametrize(
    ("block", "at"),
    [
        ({"databases": ["acme.hist"]}, "personal_accounts[0].mssql.databases[0]"),
        (
            {"check_policy": False, "check_expiration": True},
            "personal_accounts[0].mssql.check_expiration",
        ),
    ],
)
def test_a_personal_rules_mssql_block_is_checked_as_an_application_entrys(
    block: dict[str, Any], at: str
) -> None:
    assert at in refused(personal_mssql(mssql=block))


def test_a_personal_rules_roles_and_mssql_block_load_on_a_sql_server_target() -> None:
    config = build_config(
        personal_mssql(
            roles=["db_datareader"], mssql={"databases": ["acme"], "check_policy": False}
        )
    )

    rule = config.personal_accounts[0]
    assert rule.roles == ("db_datareader",)
    assert rule.mssql.databases == ("acme",)
    assert rule.is_user_apply_entry


def test_a_personal_rules_roles_without_databases_are_refused_on_sql_server() -> None:
    message = refused(personal_mssql(roles=["db_datareader"]))

    assert "personal_accounts[0].mssql.databases" in message
    assert "lists no `mssql: databases`" in message


def test_roles_and_databases_load_on_a_role_predicate_entry() -> None:
    """A predicate entry gets roles, so it lists the databases that hold them."""
    config = build_config(
        document(
            targets=[MSSQL_SERVER],
            personal_accounts=[
                {
                    "role": "dev_hand_role",
                    "roles": ["db_datareader"],
                    "mssql": {"databases": ["acme"]},
                }
            ],
        )
    )

    assert config.personal_accounts[0].mssql.databases == ("acme",)


@pytest.mark.parametrize("flag", ["check_policy", "check_expiration"])
@pytest.mark.parametrize("predicate", [{"role": "dev_hand_role"}, {"profile": "default"}])
def test_the_flags_on_a_predicate_entry_are_refused(predicate: dict[str, str], flag: str) -> None:
    """The logins a predicate admits keep their flags (UC-4 §7.5, #1795)."""
    message = refused(
        document(
            targets=[MSSQL_SERVER],
            personal_accounts=[{**predicate, "mssql": {"databases": ["acme"], flag: True}}],
        )
    )

    assert f"personal_accounts[0].mssql.{flag}" in message
    assert f"declared by `{next(iter(predicate))}:`" in message
    assert "keep their policy flags" in message


@pytest.mark.parametrize("predicate", [{"role": "dev_hand_role"}, {"profile": "default"}])
def test_databases_without_roles_on_a_predicate_entry_are_refused(
    predicate: dict[str, str],
) -> None:
    """A predicate entry's databases are where its roles are granted: with
    none, they would only give every login it admits a user (UC-4 §7.5)."""
    message = refused(
        document(
            targets=[MSSQL_SERVER],
            personal_accounts=[{**predicate, "mssql": {"databases": ["acme"]}}],
        )
    )

    assert "personal_accounts[0].mssql.databases" in message
    assert "with no `roles:`" in message


def test_a_personal_rules_mssql_block_is_refused_on_another_products_target() -> None:
    message = refused(
        document(
            targets=[PERSONAL_MYSQL],
            personal_accounts=[{"accounts": ["dev_alpha@%"], "mssql": {"databases": ["acme"]}}],
        )
    )

    assert "personal_accounts[0].mssql" in message
    assert "a personal account rule sets `mssql:`" in message
    assert "MySQL target 'my-dev'" in message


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

    # As the config spells them: the plan shows that spelling (#1784).
    assert roles == frozenset({"acme_app_role", "Acme_Read"})
    assert exact is True


def test_declared_roles_for_a_personal_account() -> None:
    config = build_config(personal(roles=["acme_read_role"]))

    assert declared_roles(config, "dev_alpha", "appdb-dev-alpha") == (
        frozenset({"acme_read_role"}),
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

    assert roles == frozenset({"acme_other_role"})
    assert exact is True


def test_an_override_that_does_not_match_leaves_the_entrys_roles() -> None:
    config = build_config(
        application(
            roles=["acme_app_role"],
            overrides=[{"where": {"tier": "batch"}, "roles": ["acme_other_role"]}],
        )
    )

    assert declared_roles(config, "acme_app_user", "appdb-dev-alpha")[0] == frozenset(
        {"acme_app_role"}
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


def test_schema_5_11_validates_samples() -> None:
    assert SCHEMA_VERSION == "5.11"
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
            },
            {"accounts": ["dev_beta"], "mssql": {"databases": ["acme"], "check_policy": True}},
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
    plugin = {"name": "acme", "accounts": ["a@%"], "mariadb": {"plugin": "ed25519"}}
    assert list(validator.iter_errors({"version": 1, "applications": [plugin]})) == []
    other = {**plugin, "mariadb": {"plugin": "unix_socket"}}
    assert list(validator.iter_errors({"version": 1, "applications": [other]}))
    personal = {"accounts": ["dev_alpha@%"], "mariadb": {"plugin": "ed25519"}}
    assert list(validator.iter_errors({"version": 1, "personal_accounts": [personal]})) == []
    login = {
        "name": "acme",
        "accounts": ["acme_app_user"],
        "mssql": {"databases": ["acme"], "check_policy": True, "check_expiration": False},
    }
    assert list(validator.iter_errors({"version": 1, "applications": [login]})) == []
    dotted = {**login, "mssql": {"databases": ["acme.hist"]}}
    assert list(validator.iter_errors({"version": 1, "applications": [dotted]}))
    for spaced in (" acme", "acme ", " "):
        padded = {**login, "mssql": {"databases": [spaced]}}
        assert list(validator.iter_errors({"version": 1, "applications": [padded]}))
    short = {**login, "mssql": {"databases": ["a", "acme hist"]}}
    assert list(validator.iter_errors({"version": 1, "applications": [short]})) == []
