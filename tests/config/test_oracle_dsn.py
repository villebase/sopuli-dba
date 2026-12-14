"""An Oracle `dsn:` that can carry a user and a password is refused (#1865).

python-oracledb reads `user/password@` and `user@` in front of every dsn form,
and splits on the last `@`. So every `@` outside a connect descriptor is
refused; inside one, an `@` is part of a value.
"""

from __future__ import annotations

from typing import Any

import pytest

from sopuli.config.errors import ConfigError
from sopuli.config.loading import build_config
from sopuli.config.products import oracle_dsn_holds_a_login

VAULTS: dict[str, Any] = {"vault-dev": {"type": "hashicorp", "addr": "https://v.example.com"}}

DATABASE: dict[str, Any] = {
    "name": "dev-alpha",
    "type": "oracle",
    "dsn": "db-dev.example.com:1521/ALPHA",
    "environment": "dev",
    "vault": "vault-dev",
}


def document(**sections: Any) -> dict[str, Any]:
    return {"version": 1, "vaults": VAULTS, **sections}


def refused(sections: dict[str, Any]) -> str:
    with pytest.raises(ConfigError) as caught:
        build_config(document(**sections))
    return str(caught.value)


@pytest.mark.parametrize(
    "dsn",
    [
        "scott/hunter2@db-dev.example.com:1521/ALPHA",
        "scott/hunter2@//db-dev.example.com:1521/ALPHA",
        "scott/hunter2@(DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db-dev.example.com)))",
        "scott/hunter2@ALPHA_DEV",
        "scott@db-dev.example.com:1521/ALPHA",
        "scott/hunter2@db-dev.example.com:1521/ALPHA?wallet_location=/w",
        # A password may hold a `?`; the driver splits on the last `@`.
        "scott/hunter2?x@db-dev.example.com:1521/ALPHA",
        # So an `@` after `?` cannot be told from a login, and is refused too.
        "db-dev.example.com:1521/ALPHA?wallet_location=/home/scott@example/w",
        "/@ALPHA_DEV",
    ],
)
def test_a_dsn_with_a_login_is_refused_and_not_repeated(dsn: str) -> None:
    rendered = refused({"targets": [{**DATABASE, "dsn": dsn}]})

    assert "targets[0].dsn" in rendered
    assert "can carry a user and a password" in rendered
    assert "hunter2" not in rendered
    assert "scott" not in rendered


@pytest.mark.parametrize(
    "dsn",
    [
        "db-dev.example.com:1521/ALPHA",
        "//db-dev.example.com:1521/ALPHA",
        "ALPHA_DEV",
        "tcps://db-dev.example.com:2484/ALPHA?wallet_location=/home/dba/wallet",
        "(DESCRIPTION=(ADDRESS=(PROTOCOL=tcps)(HOST=db-dev.example.com)(PORT=2484))"
        "(SECURITY=(MY_WALLET_DIRECTORY=/home/dba@example/wallet)))",
    ],
)
def test_a_dsn_without_a_login_loads(dsn: str) -> None:
    config = build_config(document(targets=[{**DATABASE, "dsn": dsn}]))

    assert config.expanded_targets[0].target.dsn == dsn


def test_a_target_set_template_is_checked_after_expansion() -> None:
    rendered = refused(
        {
            "target_sets": {
                "appdb": {
                    **DATABASE,
                    "name": "appdb-{env}",
                    "dsn": "app/hunter2@db-{env}.example.com:1521/APP{env}",
                    "for_each": {"env": {"dev": {}, "qa": {}}},
                }
            }
        }
    )

    assert "can carry a user and a password" in rendered
    assert "hunter2" not in rendered


def test_leading_spaces_do_not_hide_a_descriptor() -> None:
    assert not oracle_dsn_holds_a_login("  (DESCRIPTION=(SECURITY=(MY_WALLET_DIRECTORY=/a@b)))")
