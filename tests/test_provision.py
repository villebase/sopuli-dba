"""The pure planner for ``user apply`` (UC-4 §4, §7.1). No I/O, tier 0."""

from __future__ import annotations

from sopuli.config.model import Quota
from sopuli.provision import (
    Action,
    ActionKind,
    Desired,
    Finding,
    Observed,
    RoleGrantState,
    plan,
)

CREATE = Action(ActionKind.CREATE, "account", None)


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


def test_case_insensitive_roles() -> None:
    desired = _desired(roles=frozenset({"acme_app_role"}))
    observed = _observed(roles=(RoleGrantState("acme_app_role", True),))
    assert plan(desired, observed) == ((), ())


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
        (Action(ActionKind.DEFAULT_ROLE, "roles", "ACME_APP_ROLE"),),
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
        (Action(ActionKind.DEFAULT_ROLE, "roles", "ACME_APP_ROLE,HAND_ROLE"),),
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
            Action(ActionKind.DEFAULT_ROLE, "roles", "ACME_APP_ROLE,CONNECT"),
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
