"""The statements that change a SQL Server login's password (#1551). Tier 0."""

from __future__ import annotations

import pytest

from sopuli.driver.mssql.password import SHA512, password_value
from sopuli.driver.mssql.statements import (
    MAX_NAME_CHARACTERS,
    LoginNameError,
    create_login,
    quoted_name,
    restore_policy,
    set_password_value,
)
from sopuli.exit_codes import ExitCode
from sopuli.secrets import Secret

SALT = bytes.fromhex("A1B2C3D4")


@pytest.mark.parametrize(
    ("login", "quoted"),
    [
        ("acme_app", "[acme_app]"),
        ("acme]app", "[acme]]app]"),
        ("]", "[]]]"),
        ("acme[app", "[acme[app]"),
        ("acme 'app\"", "[acme 'app\"]"),
        ("ACME\\acme_app", "[ACME\\acme_app]"),
    ],
)
def test_a_name_is_bracketed_as_quotename_writes_it(login: str, quoted: str) -> None:
    assert quoted_name(login) == quoted


def test_the_longest_name_is_taken() -> None:
    assert quoted_name("a" * MAX_NAME_CHARACTERS) == "[" + "a" * MAX_NAME_CHARACTERS + "]"


@pytest.mark.parametrize(
    ("login", "message"),
    [
        ("", "empty"),
        ("acme\napp", "control characters"),
        ("acme\x00app", "control characters"),
        ("a" * (MAX_NAME_CHARACTERS + 1), "at most 128"),
        # Outside the Basic Multilingual Plane: two code units each.
        (chr(0x1F600) * 65, "at most 128"),
        ("acme" + chr(0xD800), "cannot be encoded as UTF-16"),
        ("acme_app ", "space"),
        (" acme_app", "space"),
    ],
)
def test_a_name_no_statement_can_address_is_a_config_error(login: str, message: str) -> None:
    with pytest.raises(LoginNameError, match=message) as raised:
        quoted_name(login)

    assert raised.value.category == "config"
    assert raised.value.exit_code == ExitCode.CONFIG_INVALID


def test_the_change_sends_the_value_and_turns_the_policy_off() -> None:
    value = password_value(Secret("Acme-App-pw1"), SHA512, salt=SALT)

    statement = set_password_value("acme_app", value)

    assert statement == (
        f"ALTER LOGIN [acme_app] WITH PASSWORD = 0x{value.hex().upper()} HASHED, CHECK_POLICY = OFF"
    )
    assert "Acme-App-pw1" not in statement


def test_the_create_sends_the_value_the_declared_flags_and_the_first_database() -> None:
    """The create takes a value with the policy on (CT0, #1790 S-B)."""
    value = password_value(Secret("Acme-App-pw1"), SHA512, salt=SALT)

    statement = create_login(
        "acme_app", value, policy=True, expiration=False, default_database="acme]db"
    )

    assert statement == (
        f"CREATE LOGIN [acme_app] WITH PASSWORD = 0x{value.hex().upper()} HASHED, "
        "CHECK_POLICY = ON, CHECK_EXPIRATION = OFF, DEFAULT_DATABASE = [acme]]db]"
    )
    assert "Acme-App-pw1" not in statement


def test_the_create_without_a_database_leaves_the_default_to_the_server() -> None:
    value = password_value(Secret("Acme-App-pw1"), SHA512, salt=SALT)

    statement = create_login("acme_app", value, policy=True, expiration=True, default_database=None)

    assert statement.endswith("CHECK_POLICY = ON, CHECK_EXPIRATION = ON")


def test_the_create_refuses_expiration_without_the_policy() -> None:
    value = password_value(Secret("Acme-App-pw1"), SHA512, salt=SALT)
    with pytest.raises(ValueError, match="CHECK_EXPIRATION"):
        create_login("acme_app", value, policy=False, expiration=True, default_database=None)


def test_the_change_refuses_what_is_not_a_value() -> None:
    """The server takes a wrong value (CH3), so the statement does not."""
    with pytest.raises(ValueError, match="70-byte"):
        set_password_value("acme_app", b"\x01\x00" + bytes(24))


@pytest.mark.parametrize(
    ("policy", "expiration", "clause"),
    [
        (True, True, "CHECK_POLICY = ON, CHECK_EXPIRATION = ON"),
        (True, False, "CHECK_POLICY = ON, CHECK_EXPIRATION = OFF"),
        (False, False, "CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF"),
    ],
)
def test_the_flags_are_set_back_both_at_once(policy: bool, expiration: bool, clause: str) -> None:
    statement = restore_policy("acme]app", policy=policy, expiration=expiration)

    assert statement == f"ALTER LOGIN [acme]]app] WITH {clause}"


def test_expiration_without_the_policy_is_refused() -> None:
    with pytest.raises(ValueError, match="only with CHECK_POLICY on"):
        restore_policy("acme_app", policy=False, expiration=True)
