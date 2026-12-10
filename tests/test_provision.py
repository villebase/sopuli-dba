"""The pure planner for ``user apply`` (UC-4 §4, §7.1). No I/O, tier 0."""

from __future__ import annotations

import dataclasses

import pytest

from sopuli.config.model import Quota
from sopuli.provision import (
    MUST_CHANGE_PENDING,
    POLICY_FLAGS,
    POLICY_FLAGS_HELD,
    Action,
    ActionKind,
    Desired,
    Finding,
    Observed,
    RoleGrantState,
    default_roles_after,
    flags_value,
    hold_flags,
    plan,
    quota_bytes,
    sets_flags,
)

CREATE = Action(ActionKind.CREATE, "account", None)


def _default(*roles: str) -> Action:
    """A valued ``default_role`` step naming ``roles``."""
    return Action(ActionKind.DEFAULT_ROLE, "roles", None, roles=roles)


def _desired(**kw: object) -> Desired:
    base: dict[str, object] = {
        "roles": frozenset({"ACME_APP_ROLE"}),
        "exact": False,
        "profile": None,
        "default_tablespace": None,
        "temporary_tablespace": None,
        "quotas": (),
    }
    base.update(kw)
    return Desired(**base)  # type: ignore[arg-type]


def _observed(**kw: object) -> Observed:
    base: dict[str, object] = {
        "exists": True,
        "roles": (RoleGrantState("ACME_APP_ROLE", True),),
        "direct_privileges": (),
        "default_tablespace": None,
        "temporary_tablespace": None,
        "quotas": (),
        "owns_segments": False,
        "maintained_roles": frozenset({"CONNECT", "RESOURCE"}),
        "profile": None,
    }
    base.update(kw)
    return Observed(**base)  # type: ignore[arg-type]


def test_missing_account_creates_then_grants() -> None:
    desired = _desired(default_tablespace="acme_data", quotas=(Quota("acme_data", "unlimited"),))
    observed = _observed(exists=False, roles=())
    assert plan(desired, observed) == (
        (CREATE, Action(ActionKind.GRANT, "ACME_APP_ROLE", None)),
        (),
    )


def test_converged_account_plans_nothing() -> None:
    assert plan(_desired(), _observed()) == ((), ())


def test_a_declared_role_is_upper_cased() -> None:
    desired = _desired(roles=frozenset({"acme_app_role"}))
    observed = _observed(roles=(RoleGrantState("ACME_APP_ROLE", True),))
    assert plan(desired, observed) == ((), ())


def test_a_declared_role_held_only_in_another_spelling_is_ambiguous() -> None:
    """``acme_lower_role`` declared means ``ACME_LOWER_ROLE``. An account that
    holds only ``"acme_lower_role"`` holds another role with the same key: the
    plan names it and grants, revokes and sets no default for it."""
    for exact in (False, True):
        desired = _desired(roles=frozenset({"acme_lower_role"}), exact=exact)
        observed = _observed(roles=(RoleGrantState("acme_lower_role", False),))
        assert plan(desired, observed) == (
            (),
            (Finding("AMBIGUOUS_ROLE", "ACME_LOWER_ROLE, acme_lower_role"),),
        )
        assert default_roles_after(desired, observed) is None


def test_a_declared_profile_held_in_another_spelling_is_ambiguous() -> None:
    desired = _desired(profile="acme_prof")
    observed = _observed(profile="acme_prof")
    assert plan(desired, observed) == (
        (),
        (Finding("AMBIGUOUS_PROFILE", "ACME_PROF, acme_prof"),),
    )


def test_a_kept_role_named_with_a_comma_is_one_name() -> None:
    observed = _observed(
        roles=(RoleGrantState("ACME_APP_ROLE", False), RoleGrantState("a,b", True))
    )
    # Sorted by key, and "A,B" sorts before "ACME_APP_ROLE".
    assert plan(_desired(), observed)[0] == (_default("a,b", "ACME_APP_ROLE"),)
    assert default_roles_after(_desired(), observed) == ("a,b", "ACME_APP_ROLE")


def test_a_held_role_keeps_its_spelling_and_compares_by_key() -> None:
    held = RoleGrantState("hand_role", True)
    assert held.role == "hand_role"
    assert held.key == "HAND_ROLE"


def test_exact_revokes_a_lower_case_role_by_its_held_spelling() -> None:
    observed = _observed(
        roles=(RoleGrantState("ACME_APP_ROLE", True), RoleGrantState("hand_role", False))
    )
    assert plan(_desired(exact=True), observed) == (
        (Action(ActionKind.REVOKE, "hand_role", None),),
        (),
    )


def test_an_extra_role_is_reported_in_its_held_spelling() -> None:
    observed = _observed(
        roles=(RoleGrantState("ACME_APP_ROLE", True), RoleGrantState("hand_role", True))
    )
    assert plan(_desired(), observed) == ((), (Finding("EXTRA_ROLE", "hand_role"),))


def test_a_kept_default_role_keeps_its_spelling_in_the_default_list() -> None:
    observed = _observed(
        roles=(RoleGrantState("ACME_APP_ROLE", False), RoleGrantState("hand_role", True))
    )
    assert plan(_desired(), observed) == (
        (_default("ACME_APP_ROLE", "hand_role"),),
        (Finding("EXTRA_ROLE", "hand_role"),),
    )
    assert default_roles_after(_desired(), observed) == ("ACME_APP_ROLE", "hand_role")


@pytest.mark.parametrize("exact", [False, True])
def test_two_held_roles_with_one_key_are_ambiguous(exact: bool) -> None:
    """``"hand_role"`` and ``HAND_ROLE`` are two roles that compare equal: the
    plan names them and acts on neither, nor on the default set they are in."""
    observed = _observed(
        roles=(
            RoleGrantState("ACME_APP_ROLE", False),
            RoleGrantState("hand_role", True),
            RoleGrantState("HAND_ROLE", False),
        )
    )
    assert plan(_desired(exact=exact), observed) == (
        (),
        (Finding("AMBIGUOUS_ROLE", "HAND_ROLE, hand_role"),),
    )


def test_a_declared_role_held_in_two_spellings_is_ambiguous() -> None:
    observed = _observed(
        roles=(RoleGrantState("acme_app_role", True), RoleGrantState("ACME_APP_ROLE", True))
    )
    assert plan(_desired(), observed) == (
        (),
        (Finding("AMBIGUOUS_ROLE", "ACME_APP_ROLE, acme_app_role"),),
    )


def test_add_only_keeps_extra_and_reports() -> None:
    observed = _observed(
        roles=(RoleGrantState("ACME_APP_ROLE", True), RoleGrantState("HAND_ROLE", True))
    )
    assert plan(_desired(), observed) == ((), (Finding("EXTRA_ROLE", "HAND_ROLE"),))


def test_exact_revokes_hand_granted_only() -> None:
    observed = _observed(
        roles=(
            RoleGrantState("ACME_APP_ROLE", True),
            RoleGrantState("HAND_ROLE", False),
            RoleGrantState("CONNECT", False),
        )
    )
    assert plan(_desired(exact=True), observed) == (
        (Action(ActionKind.REVOKE, "HAND_ROLE", None),),
        (),
    )


def test_direct_privilege_reported_never_revoked() -> None:
    observed = _observed(direct_privileges=("CREATE SESSION",))
    expected = ((), (Finding("DIRECT_PRIVILEGE", "CREATE SESSION"),))
    assert plan(_desired(), observed) == expected
    assert plan(_desired(exact=True), observed) == expected


def test_granted_not_default_plans_default_role() -> None:
    observed = _observed(roles=(RoleGrantState("ACME_APP_ROLE", False),))
    assert plan(_desired(), observed) == (
        (_default("ACME_APP_ROLE"),),
        (),
    )


def test_default_role_keeps_extra_default_under_add_only() -> None:
    observed = _observed(
        roles=(
            RoleGrantState("ACME_APP_ROLE", False),
            RoleGrantState("HAND_ROLE", True),
        )
    )
    assert plan(_desired(), observed) == (
        (_default("ACME_APP_ROLE", "HAND_ROLE"),),
        (Finding("EXTRA_ROLE", "HAND_ROLE"),),
    )


def test_default_role_keeps_builtin_default_under_exact() -> None:
    observed = _observed(
        roles=(
            RoleGrantState("ACME_APP_ROLE", False),
            RoleGrantState("CONNECT", True),
            RoleGrantState("HAND_ROLE", True),
        )
    )
    assert plan(_desired(exact=True), observed) == (
        (
            Action(ActionKind.REVOKE, "HAND_ROLE", None),
            _default("ACME_APP_ROLE", "CONNECT"),
        ),
        (),
    )


def test_existing_account_no_password_action() -> None:
    desired = _desired(profile="acme_prof", default_tablespace="acme_data", exact=True)
    observed = _observed(roles=(), profile="DEFAULT")
    actions, _ = plan(desired, observed)
    assert {a.kind for a in actions} <= set(ActionKind) - {ActionKind.CREATE}
    assert all("password" not in a.subject.lower() for a in actions)


def test_tablespace_change_with_segments_is_finding_not_action() -> None:
    desired = _desired(default_tablespace="acme_data")
    observed = _observed(default_tablespace="USERS", owns_segments=True)
    assert plan(desired, observed) == (
        (),
        (Finding("TABLESPACE_NOT_MOVED", "default_tablespace"),),
    )


def test_another_plugin_is_reported_and_not_changed() -> None:
    """UC-4 §7.4, #1785 R-C: a new plugin needs a new password, which user
    apply never sets on an existing account."""
    desired = _desired(plugin="ed25519")
    observed = _observed(plugin="mysql_native_password")
    finding = Finding("PLUGIN_NOT_CHANGED", "mysql_native_password")
    assert plan(desired, observed) == ((), (finding,))


@pytest.mark.parametrize(
    ("declared", "held"),
    [("ed25519", "ed25519"), (None, "mysql_native_password"), ("ed25519", None)],
)
def test_a_plugin_is_reported_only_where_both_are_known_and_differ(
    declared: str | None, held: str | None
) -> None:
    """The same plugin, no declared one, or a product that reads none."""
    assert plan(_desired(plugin=declared), _observed(plugin=held)) == ((), ())


def test_tablespace_change_without_segments_is_attribute() -> None:
    desired = _desired(default_tablespace="acme_data")
    observed = _observed(default_tablespace="USERS")
    assert plan(desired, observed) == (
        (Action(ActionKind.ATTRIBUTE, "default_tablespace", "acme_data"),),
        (),
    )


def test_quota_change_is_attribute() -> None:
    desired = _desired(quotas=(Quota("acme_data", "unlimited"),))
    observed = _observed(quotas=(Quota("ACME_DATA", "500M"),))
    assert plan(desired, observed) == (
        (Action(ActionKind.ATTRIBUTE, "quota.ACME_DATA", "unlimited"),),
        (),
    )


def test_matching_quota_and_profile_plan_nothing() -> None:
    desired = _desired(profile="acme_prof", quotas=(Quota("acme_data", "unlimited"),))
    observed = _observed(profile="ACME_PROF", quotas=(Quota("ACME_DATA", "UNLIMITED"),))
    assert plan(desired, observed) == ((), ())


def test_new_grant_on_existing_account_default_role_is_conditional() -> None:
    observed = _observed(roles=())
    assert plan(_desired(), observed) == (
        (
            Action(ActionKind.GRANT, "ACME_APP_ROLE", None),
            Action(ActionKind.DEFAULT_ROLE, "roles", None, conditional=True),
        ),
        (),
    )


def test_new_grant_and_held_not_default_plans_one_valued_action() -> None:
    desired = _desired(roles=frozenset({"ACME_APP_ROLE", "ACME_B_ROLE"}))
    observed = _observed(roles=(RoleGrantState("ACME_APP_ROLE", False),))
    assert plan(desired, observed) == (
        (
            Action(ActionKind.GRANT, "ACME_B_ROLE", None),
            _default("ACME_APP_ROLE", "ACME_B_ROLE"),
        ),
        (),
    )


def test_default_roles_after_none_when_grant_made_it_default() -> None:
    reread = _observed(roles=(RoleGrantState("ACME_APP_ROLE", True),))
    assert default_roles_after(_desired(), reread) is None


def test_default_roles_after_list_mode_adds_new_role() -> None:
    desired = _desired(roles=frozenset({"ACME_APP_ROLE", "ACME_B_ROLE"}))
    reread = _observed(
        roles=(
            RoleGrantState("ACME_APP_ROLE", True),
            RoleGrantState("ACME_B_ROLE", False),
            RoleGrantState("HAND_ROLE", True),
        )
    )
    assert default_roles_after(desired, reread) == ("ACME_APP_ROLE", "ACME_B_ROLE", "HAND_ROLE")


def test_default_roles_after_ignores_role_not_held() -> None:
    assert default_roles_after(_desired(), _observed(roles=())) is None


@pytest.mark.parametrize(
    ("wanted", "have"),
    [
        ("1G", "1024M"),
        ("500M", "524288000"),
        ("unlimited", "-1"),
        ("unlimited", "UNLIMITED"),
    ],
)
def test_equal_quotas_converge(wanted: str, have: str) -> None:
    desired = _desired(quotas=(Quota("acme_data", wanted),))
    observed = _observed(quotas=(Quota("ACME_DATA", have),))
    assert plan(desired, observed) == ((), ())


def test_different_quota_plans_attribute() -> None:
    desired = _desired(quotas=(Quota("acme_data", "1G"),))
    observed = _observed(quotas=(Quota("ACME_DATA", "524288000"),))
    assert plan(desired, observed) == (
        (Action(ActionKind.ATTRIBUTE, "quota.ACME_DATA", "1G"),),
        (),
    )


def test_quota_bytes() -> None:
    assert quota_bytes("2K") == 2048
    assert quota_bytes("1T") == 1024**4
    assert quota_bytes("-1") is None
    with pytest.raises(ValueError, match="not a quota limit"):
        quota_bytes("lots")


@pytest.mark.parametrize("limit", ["١٢", "١٢M", "１０"])
def test_quota_bytes_takes_ascii_digits_only(limit: str) -> None:
    """``str.isdigit`` accepts Arabic-Indic and full-width digits, and the
    limit goes into a statement's text."""
    with pytest.raises(ValueError, match="not a quota limit"):
        quota_bytes(limit)


@pytest.mark.parametrize("wanted", ["0", "0M"])
def test_zero_quota_converges_with_no_row(wanted: str) -> None:
    desired = _desired(quotas=(Quota("acme_data", wanted),))
    assert plan(desired, _observed(quotas=())) == ((), ())


def test_exact_keeps_common_grant_as_finding() -> None:
    observed = _observed(
        roles=(
            RoleGrantState("ACME_APP_ROLE", False),
            RoleGrantState("COMMON_ROLE", True, common=True),
            RoleGrantState("HAND_ROLE", False),
        )
    )
    assert plan(_desired(exact=True), observed) == (
        (
            Action(ActionKind.REVOKE, "HAND_ROLE", None),
            _default("ACME_APP_ROLE", "COMMON_ROLE"),
        ),
        (Finding("COMMON_ROLE_KEPT", "COMMON_ROLE"),),
    )


@pytest.mark.parametrize("flip", [False, True])
def test_duplicate_role_rows_merge_as_default(flip: bool) -> None:
    rows = (RoleGrantState("ACME_APP_ROLE", True), RoleGrantState("ACME_APP_ROLE", False))
    observed = _observed(roles=rows[::-1] if flip else rows)
    assert plan(_desired(), observed) == ((), ())
    assert default_roles_after(_desired(), observed) is None


def _pg(**kw: object) -> Observed:
    """An existing PostgreSQL account: no default-role step, ``default`` is
    inherited, and the held ``pg_*`` roles are the built-in ones."""
    base: dict[str, object] = {
        "roles": (RoleGrantState("acme_app_role", True),),
        "maintained_roles": frozenset(),
        "default_role_step": False,
        "spelling_exact": False,
    }
    base.update(kw)
    return _observed(**base)


def test_no_default_role_step_without_default_roles() -> None:
    desired = _desired(roles=frozenset({"ACME_APP_ROLE", "ACME_READ_ROLE"}))
    assert plan(desired, _pg()) == ((Action(ActionKind.GRANT, "ACME_READ_ROLE", None),), ())
    assert default_roles_after(desired, _pg()) is None


def test_a_declared_role_held_not_inherited_is_a_finding() -> None:
    observed = _pg(roles=(RoleGrantState("acme_app_role", False),))
    assert plan(_desired(), observed) == ((), (Finding("NOT_INHERITED", "acme_app_role"),))


def test_an_extra_role_not_inherited_is_no_finding() -> None:
    observed = _pg(roles=(*_pg().roles, RoleGrantState("hand_role", False)))
    assert plan(_desired(), observed) == ((), (Finding("EXTRA_ROLE", "hand_role"),))


def test_noinherit_with_a_declared_role_is_a_finding() -> None:
    assert plan(_desired(), _pg(noinherit=True)) == ((), (Finding("NOINHERIT", "account"),))


def test_noinherit_is_one_finding_not_one_per_held_role() -> None:
    observed = _pg(roles=(RoleGrantState("acme_app_role", False),), noinherit=True)
    assert plan(_desired(), observed) == ((), (Finding("NOINHERIT", "account"),))


def test_noinherit_with_a_role_still_to_grant_is_a_finding() -> None:
    desired = _desired(roles=frozenset({"ACME_APP_ROLE", "ACME_READ_ROLE"}))
    actions, findings = plan(desired, _pg(noinherit=True))
    assert findings == (Finding("NOINHERIT", "account"),)


def test_noinherit_on_a_missing_account_is_no_finding() -> None:
    observed = _pg(exists=False, roles=(), noinherit=True)
    assert plan(_desired(), observed) == (
        (CREATE, Action(ActionKind.GRANT, "ACME_APP_ROLE", None)),
        (),
    )


def test_exact_keeps_a_grant_another_role_made() -> None:
    observed = _pg(
        roles=(
            *_pg().roles,
            RoleGrantState("theirs_role", True, others=True),
            RoleGrantState("hand_role", True),
        )
    )
    assert plan(_desired(exact=True), observed) == (
        (Action(ActionKind.REVOKE, "hand_role", None),),
        (Finding("GRANT_KEPT", "theirs_role"),),
    )


def test_add_only_reports_a_grant_another_role_made_as_extra() -> None:
    observed = _pg(roles=(*_pg().roles, RoleGrantState("theirs_role", True, others=True)))
    assert plan(_desired(), observed) == ((), (Finding("EXTRA_ROLE", "theirs_role"),))


def test_exact_keeps_a_builtin_pg_role_unreported() -> None:
    observed = _pg(
        roles=(*_pg().roles, RoleGrantState("pg_read_all_stats", True)),
        maintained_roles=frozenset({"pg_read_all_stats"}),
    )
    assert plan(_desired(exact=True), observed) == ((), ())


def test_two_held_spellings_are_ambiguous_without_exact_spelling() -> None:
    observed = _pg(roles=(*_pg().roles, RoleGrantState("ACME_APP_ROLE", True)))
    actions, findings = plan(_desired(), observed)
    assert actions == ()
    assert findings == (Finding("AMBIGUOUS_ROLE", "ACME_APP_ROLE, acme_app_role"),)


# ------------------------------------------------- a grant not yet default ---
# MySQL: a granted role is not a default role until SET DEFAULT ROLE names it,
# and a new account has none (UC-4 §7.3).


def _mysql(**kw: object) -> Observed:
    base: dict[str, object] = {
        "roles": (RoleGrantState("acme_app_role@%", True),),
        "maintained_roles": frozenset(),
        "spelling_exact": False,
        "grants_default": False,
    }
    base.update(kw)
    return _observed(**base)


def test_a_missing_account_gets_its_roles_as_default_roles_after_the_grants() -> None:
    desired = _desired(roles=frozenset({"acme_app_role@%", "acme_read_role@%"}))
    observed = _mysql(exists=False, roles=())
    assert plan(desired, observed) == (
        (
            CREATE,
            Action(ActionKind.GRANT, "acme_app_role@%", None),
            Action(ActionKind.GRANT, "acme_read_role@%", None),
            _default("acme_app_role@%", "acme_read_role@%"),
        ),
        (),
    )


def test_a_missing_account_with_no_roles_plans_no_default_role_step() -> None:
    assert plan(_desired(roles=frozenset()), _mysql(exists=False, roles=())) == ((CREATE,), ())


def test_a_new_grant_plans_a_valued_default_role_step_not_a_conditional_one() -> None:
    """A grant is never default here, so the set after it is known now, with
    the kept default roles in their held spelling."""
    desired = _desired(roles=frozenset({"acme_app_role@%", "acme_read_role@%"}))
    observed = _mysql(roles=(*_mysql().roles, RoleGrantState("hand_role@%", True)))
    assert plan(desired, observed) == (
        (
            Action(ActionKind.GRANT, "acme_read_role@%", None),
            _default("acme_app_role@%", "acme_read_role@%", "hand_role@%"),
        ),
        (Finding("EXTRA_ROLE", "hand_role@%"),),
    )


def test_a_converged_account_plans_nothing_where_grants_are_not_default() -> None:
    assert plan(_desired(roles=frozenset({"acme_app_role@%"})), _mysql()) == ((), ())


# SQL Server (UC-4 §7.5): a login has a user in each listed database, and a
# role is keyed by its database. No default roles, as on PostgreSQL.


def _mssql(**kw: object) -> Observed:
    base: dict[str, object] = {
        "roles": (RoleGrantState("acme.acme_app_role", True),),
        "maintained_roles": frozenset(),
        "default_role_step": False,
        "spelling_exact": False,
        "users": frozenset({"ACME"}),
    }
    base.update(kw)
    return _observed(**base)


def _user(database: str) -> Action:
    return Action(ActionKind.CREATE_USER, database, None)


def test_a_new_login_creates_a_user_in_each_database_before_its_grants() -> None:
    desired = _desired(
        roles=frozenset({"acme.acme_app_role", "acme_hist.acme_read_role"}),
        databases=("acme", "acme_hist"),
    )
    assert plan(desired, _mssql(exists=False, roles=(), users=frozenset())) == (
        (
            CREATE,
            _user("acme"),
            _user("acme_hist"),
            Action(ActionKind.GRANT, "acme.acme_app_role", None),
            Action(ActionKind.GRANT, "acme_hist.acme_read_role", None),
        ),
        (),
    )


def test_a_login_that_exists_gets_the_users_it_lacks_and_then_their_roles() -> None:
    """A run that stopped after the create, or one `CREATE USER` that failed,
    converges on the next run (UC-4 §6)."""
    desired = _desired(
        roles=frozenset({"acme.acme_app_role", "acme_hist.acme_read_role"}),
        databases=("acme", "acme_hist"),
    )
    assert plan(desired, _mssql()) == (
        (_user("acme_hist"), Action(ActionKind.GRANT, "acme_hist.acme_read_role", None)),
        (),
    )


def test_a_user_is_matched_by_its_database_in_any_case() -> None:
    desired = _desired(roles=frozenset({"acme.acme_app_role"}), databases=("Acme",))
    assert plan(desired, _mssql()) == ((), ())


def test_a_user_read_in_another_spelling_still_counts() -> None:
    """The comparison does not rely on the read having upper-cased the names."""
    desired = _desired(roles=frozenset({"acme.acme_app_role"}), databases=("ACME",))
    assert plan(desired, _mssql(users=frozenset({"acme"}))) == ((), ())


def test_a_database_listed_twice_gets_one_user() -> None:
    desired = _desired(roles=frozenset(), databases=("acme_hist", "ACME_HIST"))
    assert plan(desired, _mssql(roles=()))[0] == (_user("acme_hist"),)


def test_a_login_with_no_database_listed_gets_no_user() -> None:
    assert plan(_desired(roles=frozenset()), _mssql(exists=False, roles=(), users=frozenset())) == (
        (CREATE,),
        (),
    )


def test_roles_exact_compares_roles_keyed_by_database() -> None:
    """A role of the same name in another database is another role."""
    desired = _desired(roles=frozenset({"acme.acme_app_role"}), exact=True, databases=("acme",))
    observed = _mssql(
        roles=(
            RoleGrantState("acme.acme_app_role", True),
            RoleGrantState("acme_hist.acme_app_role", True),
        ),
        users=frozenset({"ACME", "ACME_HIST"}),
    )
    assert plan(desired, observed) == (
        (Action(ActionKind.REVOKE, "acme_hist.acme_app_role", None),),
        (),
    )


def _flags_step(policy: bool, expiration: bool) -> Action:
    return Action(ActionKind.ATTRIBUTE, POLICY_FLAGS, flags_value(policy, expiration))


_ACME = {"roles": frozenset({"acme.acme_app_role"}), "databases": ("acme",)}


def test_a_login_with_the_declared_flags_plans_nothing() -> None:
    observed = _mssql(check_policy=True, check_expiration=False)
    assert plan(_desired(**_ACME), observed) == ((), ())


@pytest.mark.parametrize(
    ("held", "declared"),
    [
        ((False, False), (True, False)),
        ((True, True), (True, False)),
        ((True, False), (True, True)),
        ((True, False), (False, False)),
    ],
)
def test_a_login_with_other_flags_plans_one_step_that_sets_both(
    held: tuple[bool, bool], declared: tuple[bool, bool]
) -> None:
    """A login a DBA changed by hand is turned back to the declared flags,
    the defaults included (UC-4 §7.5, #1790 S-B)."""
    desired = _desired(**_ACME, check_policy=declared[0], check_expiration=declared[1])
    observed = _mssql(check_policy=held[0], check_expiration=held[1])
    assert plan(desired, observed) == ((_flags_step(*declared),), ())


def test_the_flags_step_comes_after_the_users_and_grants() -> None:
    desired = _desired(roles=frozenset({"acme_hist.acme_read_role"}), databases=("acme_hist",))
    observed = _mssql(roles=(), users=frozenset(), check_policy=False, check_expiration=False)
    assert plan(desired, observed)[0] == (
        _user("acme_hist"),
        Action(ActionKind.GRANT, "acme_hist.acme_read_role", None),
        _flags_step(True, False),
    )


def test_a_pending_must_change_keeps_the_flags_and_reports_them() -> None:
    """The server turns no flag off while MUST_CHANGE is pending, 15128, so
    the plan leaves them and does not refuse (#1790, Q2)."""
    observed = _mssql(check_policy=True, check_expiration=True, must_change=True)
    assert plan(_desired(**_ACME), observed) == ((), (Finding(MUST_CHANGE_PENDING, POLICY_FLAGS),))


def test_a_must_change_the_session_could_not_read_still_plans_the_step() -> None:
    """The driver's plan-time check refuses it, naming what the run-as
    login lacks."""
    observed = _mssql(check_policy=True, check_expiration=True, must_change=None)
    assert plan(_desired(**_ACME), observed) == ((_flags_step(True, False),), ())


def test_a_login_with_no_flags_read_plans_no_flags_step() -> None:
    """Another product, or a login that is not a SQL login."""
    desired = _desired(**_ACME, check_policy=False)
    assert plan(desired, _mssql()) == ((), ())


def test_a_predicate_entrys_login_keeps_its_flags() -> None:
    """A personal entry declared by `role:` gets roles only (UC-4 §7.5)."""
    desired = _desired(**_ACME, compare_flags=False)
    observed = _mssql(check_policy=False, check_expiration=False)
    assert plan(desired, observed) == ((), ())


def test_a_new_login_gets_its_flags_in_the_create() -> None:
    desired = _desired(**_ACME, check_policy=False)
    observed = _mssql(exists=False, roles=(), users=frozenset())
    assert all(action.kind is not ActionKind.ATTRIBUTE for action in plan(desired, observed)[0])


def test_held_flags_replace_the_step_with_a_finding() -> None:
    desired = _desired(roles=frozenset({"acme_hist.acme_read_role"}), databases=("acme_hist",))
    observed = _mssql(roles=(), users=frozenset(), check_policy=False, check_expiration=False)
    actions, findings = plan(desired, observed)
    assert sets_flags(actions)
    assert hold_flags(actions, findings) == (
        (_user("acme_hist"), Action(ActionKind.GRANT, "acme_hist.acme_read_role", None)),
        (Finding(POLICY_FLAGS_HELD, POLICY_FLAGS),),
    )


def test_holding_a_plan_without_the_flags_step_changes_nothing() -> None:
    actions = (_user("acme"),)
    assert not sets_flags(actions)
    assert hold_flags(actions, ()) == (actions, ())


# ----------------------------------------------- how a role is named (#1784) ---


def test_oracle_names_a_declared_role_by_its_upper_cased_spelling() -> None:
    """An unquoted name means its upper-cased spelling, so that is the role."""
    desired = _desired(roles=frozenset({"acme_read_role"}))
    actions, _ = plan(desired, _observed(exists=False, roles=()))
    assert Action(ActionKind.GRANT, "ACME_READ_ROLE", None) in actions


def test_elsewhere_a_declared_role_is_named_as_the_config_spells_it() -> None:
    """The key only matches the role; the driver finds the server's spelling."""
    desired = _desired(roles=frozenset({"Acme_Read_Role"}))
    actions, _ = plan(desired, _observed(exists=False, roles=(), spelling_exact=False))
    assert Action(ActionKind.GRANT, "Acme_Read_Role", None) in actions


def test_a_role_held_in_another_spelling_is_still_converged_by_its_key() -> None:
    desired = _desired(roles=frozenset({"Acme_Read_Role"}))
    observed = _observed(roles=(RoleGrantState("acme_read_role", True),), spelling_exact=False)
    assert plan(desired, observed) == ((), ())


def test_two_spellings_of_one_role_in_the_config_are_one_grant() -> None:
    desired = _desired(roles=frozenset({"acme_read_role@%", "ACME_READ_ROLE@%"}))
    actions, _ = plan(desired, _mysql(exists=False, roles=()))
    assert actions == (
        CREATE,
        Action(ActionKind.GRANT, "ACME_READ_ROLE@%", None),
        _default("ACME_READ_ROLE@%"),
    )


def test_a_sql_server_key_keeps_the_config_spelling_of_its_database() -> None:
    desired = _desired(roles=frozenset({"Acme_Hist.acme_read_role"}), databases=("Acme_Hist",))
    actions, _ = plan(desired, _mssql(roles=(), users=frozenset({"ACME_HIST"})))
    assert actions == (Action(ActionKind.GRANT, "Acme_Hist.acme_read_role", None),)


def test_observed_requires_profile() -> None:
    names = {f.name for f in dataclasses.fields(Observed) if f.default is dataclasses.MISSING}
    assert "profile" in names
