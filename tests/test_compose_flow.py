"""``config compose``'s questions, driven by a scripted asker.

Tier 0: no terminal and no file. :class:`ScriptedAsker` gives the answers in
order and records every prompt and every message, so a test can check what
was asked, what was said, and the answers that came out.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import PurePosixPath

import pytest

from sopuli.compose_flow import ask_answers
from sopuli.config.compose import FileStore, HashicorpStore, OciStore, next_steps


class ScriptedAsker:
    def __init__(self, answers: Sequence[str | bool]) -> None:
        self.answers = list(answers)
        self.prompts: list[str] = []
        self.said: list[str] = []

    def _next(self, prompt: str) -> str | bool:
        self.prompts.append(prompt)
        if not self.answers:
            raise AssertionError(f"no scripted answer for {prompt!r}")
        return self.answers.pop(0)

    def text(self, prompt: str, *, default: str | None = None) -> str:
        answer = self._next(prompt)
        assert isinstance(answer, str), prompt
        return answer if answer != "" or default is None else default

    def choice(self, prompt: str, options: tuple[str, ...], *, default: str | None = None) -> str:
        answer = self.text(prompt, default=default)
        assert answer in options, (prompt, answer, options)
        return answer

    def confirm(self, prompt: str, *, default: bool) -> bool:
        answer = self._next(prompt)
        assert isinstance(answer, bool), prompt
        return answer

    def say(self, message: str) -> None:
        self.said.append(message)


Script = list[str | bool]


def target(
    name: str = "dev-alpha", environment: str = "dev", dsn: str = "db.example.com:5432"
) -> Script:
    """A PostgreSQL target's answers, with `env` and its default variable for
    the admin password."""
    return [name, environment, dsn, "env", "sopuli_svc", ""]


def oracle_target(name: str = "dev-alpha", environment: str = "dev") -> Script:
    return [name, environment, "db.example.com:1521/ALPHA", "env", "sopuli_svc", "", "none"]


HASHICORP: Script = [
    True, "hashicorp", "vault-main", "https://vault.example.com:8200", "kv", "2", "token",
]  # fmt: skip


def test_targets_only_path() -> None:
    asker = ScriptedAsker(["postgresql", *target(), False, False, False])

    answers = ask_answers(asker)

    assert answers.product == "postgresql"
    assert [t.name for t in answers.targets] == ["dev-alpha"]
    assert answers.store is None
    assert answers.applications == ()
    assert answers.run_as is None


def test_application_with_a_hashicorp_store() -> None:
    asker = ScriptedAsker(
        [
            "postgresql",
            *target(),
            False,
            True,
            False,
            *HASHICORP,
            "acme",
            "acme_app_user",
            True,
            False,
        ]
    )

    answers = ask_answers(asker)

    assert isinstance(answers.store, HashicorpStore)
    assert answers.applications[0].secret_template == "vault-main:acme/{env}/db#passwords/{account}"
    assert any("vault-main:acme/dev/db#passwords/acme_app_user" in line for line in asker.said)


def test_oci_store_has_its_own_template() -> None:
    oci: Script = [
        True,
        "oci",
        "vault-oci",
        "ocid1.vault.oc1.eu-frankfurt-1.exampleuniqueid",
        "ocid1.compartment.oc1..exampleuniqueid",
        "ocid1.key.oc1.eu-frankfurt-1.exampleuniqueid",
        "",
        "config_file",
    ]
    asker = ScriptedAsker(
        ["postgresql", *target(), False, True, False, *oci, "acme", "acme_app_user", True, False]
    )

    answers = ask_answers(asker)

    assert isinstance(answers.store, OciStore)
    assert answers.store.region is None
    assert answers.applications[0].secret_template == "vault-oci:acme-{env}-db#passwords/{account}"


def test_a_typed_template_is_checked() -> None:
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, True, False, *HASHICORP,
            "acme", "acme_app_user", False,
            "vault-main:acme/{env}/db?#{account}",  # `?` is refused in a path
            "vault-main:acme/{env}/{target}#{account}",
            False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.applications[0].secret_template == "vault-main:acme/{env}/{target}#{account}"
    assert any("`?`" in line for line in asker.said)


def test_second_application_is_offered_once() -> None:
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, True, False, *HASHICORP,
            "acme", "acme_app_user", True, True,
            "acme_batch", "acme_batch_user", True,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert [a.name for a in answers.applications] == ["acme", "acme_batch"]
    assert asker.answers == []


def test_prod_target_never_offers_file_store() -> None:
    asker = ScriptedAsker(["postgresql", *target("prod-alpha", "prod"), False, True, False, False])

    answers = ask_answers(asker)

    assert answers.store is None
    assert answers.applications == ()
    assert any("need a vault" in line for line in asker.said)


def test_file_store_says_the_age_keygen_steps() -> None:
    identity = "~/sopuli-file/identity.txt"
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, True, False,
            False, "vault-file", "~/sopuli-file/store.age", identity,
            "acme", "acme_app_user", True, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert isinstance(answers.store, FileStore)
    assert any(f"age-keygen -o {identity}" in line for line in asker.said)
    assert any("not for production" in line for line in asker.said)


def test_file_store_paths_must_be_absolute_or_home() -> None:
    # Review Focus 5.
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, True, False,
            False, "vault-file", "store.age", "~/sopuli-file/store.age",
            "identity.txt", "~/sopuli-file/identity.txt",
            "acme", "acme_app_user", True, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert isinstance(answers.store, FileStore)
    assert answers.store.addr == "~/sopuli-file/store.age"
    assert sum("absolute" in line for line in asker.said) == 2


def test_kv_v1_is_refused_and_reasked() -> None:
    hashicorp_v1: Script = [
        True,
        "hashicorp",
        "vault-main",
        "https://vault.example.com:8200",
        "kv",
        "1",
        "2",
        "token",
    ]
    asker = ScriptedAsker(
        [
            "postgresql",
            *target(),
            False,
            True,
            False,
            *hashicorp_v1,
            "acme",
            "acme_app_user",
            True,
            False,
        ]
    )

    answers = ask_answers(asker)

    assert isinstance(answers.store, HashicorpStore)
    assert any("version 1" in line for line in asker.said)


def test_plain_http_vault_off_loopback_is_reasked() -> None:
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, True, False,
            True, "hashicorp", "vault-main", "http://vault.example.com:8200", "kv", "2", "token",
            "hashicorp", "vault-main", "https://vault.example.com:8200", "kv", "2", "token",
            "acme", "acme_app_user", True, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert isinstance(answers.store, HashicorpStore)
    assert answers.store.addr == "https://vault.example.com:8200"


def test_dsn_with_password_is_reasked_and_not_echoed() -> None:
    # Review Focus 1.
    asker = ScriptedAsker(
        [
            "postgresql",
            *target(dsn="postgresql://u:hunter2@db.example.com/acme"),
            *target(),
            False, False, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.targets[0].dsn == "db.example.com:5432"
    assert any("connection URI" in line for line in asker.said)
    assert all("hunter2" not in line for line in asker.said)


def test_a_target_name_used_twice_is_reasked_at_once() -> None:
    # Review Focus 2.
    asker = ScriptedAsker(
        [
            "postgresql", *target("dev-alpha"), True,
            "dev-alpha", *target("dev-beta"), False,
            False, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert [t.name for t in answers.targets] == ["dev-alpha", "dev-beta"]
    assert any("already" in line for line in asker.said)


def test_an_account_typed_twice_is_reasked() -> None:
    # Review Focus 2.
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, True, False, *HASHICORP,
            "acme", "acme_app_user, acme_app_user", "acme_app_user", True, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.applications[0].accounts == ("acme_app_user",)
    assert any("twice" in line for line in asker.said)


def test_a_mysql_account_without_a_host_is_reasked() -> None:
    # Review Focus 3.
    mysql_target: Script = ["dev-alpha", "dev", "db.example.com:3306", "env", "sopuli_svc", ""]
    asker = ScriptedAsker(
        [
            "mysql", *mysql_target, False, True, False, *HASHICORP,
            "acme", "acme_app_user", "acme_app_user@%", True, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.applications[0].accounts == ("acme_app_user@%",)
    assert (
        answers.applications[0].secret_template == "vault-main:acme/{env}/{host}#passwords/{user}"
    )
    assert any("acme_app@%" in line for line in asker.said)


def test_oracle_asks_scope_and_container() -> None:
    asker = ScriptedAsker(
        [
            "oracle", "dev-alpha", "dev", "db.example.com:1521/ALPHA", "env", "sopuli_svc", "",
            "pdb", "ALPHA", False, False, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.targets[0].oracle_scope == "pdb"
    assert answers.targets[0].oracle_container == "ALPHA"


def test_oracle_wallet_asks_no_username() -> None:
    asker = ScriptedAsker(
        ["oracle", "dev-alpha", "dev", "ALPHA_DEV", "external", "none", False, False, False]
    )

    answers = ask_answers(asker)

    assert answers.targets[0].admin.method == "external"
    assert answers.targets[0].admin.username is None


def test_wallet_is_not_offered_off_oracle() -> None:
    asker = ScriptedAsker(["postgresql", "dev-alpha", "dev", "db.example.com:5432", "external"])

    with pytest.raises(AssertionError, match="external"):
        ask_answers(asker)


def test_run_as_env_refuses_the_admin_variable() -> None:
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, False, True,
            "env", "dba_alpha", "SOPULI_DB_ADMIN_PASSWORD", "SOPULI_RUN_AS_PASSWORD",
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.run_as is not None
    assert answers.run_as.password_env == "SOPULI_RUN_AS_PASSWORD"
    assert any("SOPULI_DB_ADMIN_PASSWORD" in line for line in asker.said)


def test_each_admin_login_names_its_own_variable() -> None:
    # From the review of #1868: two targets whose admins have different
    # passwords cannot share one variable, or one of them cannot log in.
    asker = ScriptedAsker(
        [
            "postgresql",
            "dev-alpha", "dev", "db.example.com:5432", "env", "sopuli_svc", "", True,
            "prod-alpha", "prod", "db.example.com:5433", "env", "sopuli_svc",
            "SOPULI_PROD_ADMIN_PASSWORD", False,
            False, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.targets[0].admin.password_env is None
    assert answers.targets[1].admin.password_env == "SOPULI_PROD_ADMIN_PASSWORD"
    steps = "\n".join(next_steps(answers, PurePosixPath("/x/sopuli.yaml")))
    assert "SOPULI_DB_ADMIN_PASSWORD to the password of dev-alpha's admin login" in steps
    assert "SOPULI_PROD_ADMIN_PASSWORD to the password of prod-alpha's admin login" in steps


def test_run_as_env_refuses_a_variable_an_admin_names() -> None:
    asker = ScriptedAsker(
        [
            "postgresql",
            "dev-alpha", "dev", "db.example.com:5432", "env", "sopuli_svc", "SOPULI_DEV_ADMIN",
            False, False, True,
            "env", "dba_alpha", "SOPULI_DEV_ADMIN", "",
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.run_as is not None
    assert answers.run_as.password_env == "SOPULI_RUN_AS_PASSWORD"
    assert any("SOPULI_DEV_ADMIN" in line for line in asker.said)


def test_oracle_target_lines_are_complete() -> None:
    asker = ScriptedAsker(["oracle", *oracle_target(), False, False, False])

    answers = ask_answers(asker)

    assert answers.targets[0].oracle_scope is None


# --- Final review fixes ------------------------------------------------------


def test_a_reused_application_name_is_reasked_at_the_name() -> None:
    # Once ended in an endless loop over the accounts.
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, True, False, *HASHICORP,
            "acme", "acme_app_user", True, True,
            "acme", "acme_batch", "acme_batch_user", True,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert [a.name for a in answers.applications] == ["acme", "acme_batch"]
    assert any("already" in line for line in asker.said)


def test_an_application_name_the_template_cannot_hold_is_reasked() -> None:
    # `#` ends a secret ref's path, so the proposed template breaks. Once
    # ended in an endless loop over the accounts.
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, True, False, *HASHICORP,
            "ac#me", "acme", "acme_app_user", True, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.applications[0].name == "acme"


@pytest.mark.parametrize("on_vault", [True, False], ids=["hashicorp", "file"])
def test_a_store_name_the_template_cannot_hold_is_reasked(on_vault: bool) -> None:
    if on_vault:
        store: Script = [
            True, "hashicorp", "bad#name", "https://vault.example.com:8200", "kv", "2", "token",
            "hashicorp", "vault-main", "https://vault.example.com:8200", "kv", "2", "token",
        ]  # fmt: skip
    else:
        store = [
            False, "bad#name", "~/sopuli-file/store.age", "~/sopuli-file/identity.txt",
            "vault-file", "~/sopuli-file/store.age", "~/sopuli-file/identity.txt",
        ]  # fmt: skip
    asker = ScriptedAsker(
        ["postgresql", *target(), False, True, False, *store, "acme", "acme_app_user", True, False]
    )

    answers = ask_answers(asker)

    assert answers.store is not None
    assert "#" not in answers.store.name


def test_an_oracle_dsn_with_a_login_is_reasked_and_not_echoed() -> None:
    # The loader accepts `user/password@host:port/service` on Oracle (#1865);
    # compose refuses it so a newcomer's first file never holds a password.
    asker = ScriptedAsker(
        [
            "oracle",
            "dev-alpha", "dev", "scott/hunter2@db.example.com:1521/ALPHA",
            "db.example.com:1521/ALPHA", "env", "sopuli_svc", "", "none",
            False, False, False,
        ]
    )  # fmt: skip

    answers = ask_answers(asker)

    assert answers.targets[0].dsn == "db.example.com:1521/ALPHA"
    assert any("@" in line for line in asker.said)
    assert all("hunter2" not in line for line in asker.said)


def test_the_key_folder_is_right_for_a_windows_path() -> None:
    identity = "C:\\Users\\dba\\sopuli-file\\identity.txt"
    asker = ScriptedAsker(
        [
            "postgresql", *target(), False, True, False,
            False, "vault-file", "C:\\Users\\dba\\sopuli-file\\store.age", identity,
            "acme", "acme_app_user", True, False,
        ]
    )  # fmt: skip

    ask_answers(asker)

    assert any("mkdir C:\\Users\\dba\\sopuli-file" in line for line in asker.said)


@pytest.mark.parametrize(
    ("character", "named"),
    [
        ("\x7f", "U+007F"),
        ("\u2028", "U+2028"),
        ("\u0085", "U+0085"),
        ("\t", "U+0009"),
        # Format characters: a bidi override or a zero-width space makes the
        # file show something other than what the loader reads.
        ("\u202e", "U+202E"),
        ("\u200b", "U+200B"),
    ],
)
def test_a_control_character_or_line_break_is_reasked(character: str, named: str) -> None:
    # #1869: YAML reads U+2028, U+2029 and U+0085 as line breaks, so one in a
    # comment ends it early; a control character is refused by the loader
    # with a message that does not say which answer held it.
    asker = ScriptedAsker(["postgresql", f"dev{character}alpha", *target(), False, False, False])

    answers = ask_answers(asker)

    assert answers.targets[0].name == "dev-alpha"
    assert any(named in line for line in asker.said)
