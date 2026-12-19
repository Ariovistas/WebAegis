"""Local accounts: password storage, sessions, throttling, roles and CSRF."""

from datetime import timedelta

import pytest

from webaegis.auth import PERMISSIONS, ROLES, Accounts, AuthError, Principal, hash_password, verify_password
from webaegis.store import iso, utcnow


def test_password_hash_roundtrip_and_salting():
    a, b = hash_password("correct horse battery"), hash_password("correct horse battery")
    assert a != b and a.startswith("scrypt$")
    assert verify_password("correct horse battery", a)
    assert not verify_password("correct horse battery!", a)
    assert not verify_password("anything", "not-a-hash")


def test_short_passwords_are_refused():
    with pytest.raises(AuthError):
        hash_password("short")


@pytest.fixture
def accounts(ws) -> Accounts:
    ws.accounts.create_user("alice", "reviewer", "alice-test-pass", actor="setup")
    return ws.accounts


def test_create_user_validation(accounts):
    with pytest.raises(AuthError):
        accounts.create_user("alice", "operator", "another-test-pass")  # duplicate
    with pytest.raises(AuthError):
        accounts.create_user("bad name!", "operator", "another-test-pass")
    with pytest.raises(AuthError):
        accounts.create_user("bob", "superuser", "another-test-pass")
    assert accounts.create_user("Bob", "operator", "another-test-pass")["username"] == "bob"


def test_login_creates_a_session_and_logout_ends_it(accounts):
    token, p = accounts.login("ALICE", "alice-test-pass")
    assert p.username == "alice" and p.role == "reviewer" and len(p.csrf_token) >= 20
    assert accounts.principal(token).user_id == p.user_id
    accounts.logout(token)
    with pytest.raises(AuthError):
        accounts.principal(token)


def test_tokens_are_stored_hashed(ws, accounts):
    token, _ = accounts.login("alice", "alice-test-pass")
    rows = ws.store.all("SELECT token_hash FROM session")
    assert rows and all(token not in r["token_hash"] for r in rows)


def test_expired_session_is_rejected(ws, accounts):
    token, _ = accounts.login("alice", "alice-test-pass")
    with ws.store.transaction() as db:
        db.execute("UPDATE session SET expires_at=?", (iso(utcnow() - timedelta(minutes=1)),))
    with pytest.raises(AuthError):
        accounts.principal(token)


def test_wrong_password_and_unknown_user_look_the_same(accounts):
    with pytest.raises(AuthError) as a:
        accounts.login("alice", "wrong-password-x")
    with pytest.raises(AuthError) as b:
        accounts.login("nobody", "wrong-password-x")
    assert str(a.value) == str(b.value)


def test_throttling_after_failures(accounts):
    for _ in range(5):
        with pytest.raises(AuthError):
            accounts.login("alice", "wrong-password-x")
    with pytest.raises(AuthError) as exc:
        accounts.login("alice", "alice-test-pass")
    assert exc.value.code == "throttled"


def test_password_change_ends_sessions(accounts):
    token, _ = accounts.login("alice", "alice-test-pass")
    accounts.set_password("alice", "alice-new-test-pass")
    with pytest.raises(AuthError):
        accounts.principal(token)
    accounts.login("alice", "alice-new-test-pass")


def test_disabled_user_loses_sessions(accounts):
    token, _ = accounts.login("alice", "alice-test-pass")
    accounts.disable_user("alice")
    with pytest.raises(AuthError):
        accounts.principal(token)
    with pytest.raises(AuthError):
        accounts.login("alice", "alice-test-pass")


def test_csrf_check():
    p = Principal("u1", "x", "operator", "expected-token-value")
    Accounts.check_csrf(p, "expected-token-value")
    for bad in (None, "", "other"):
        with pytest.raises(AuthError):
            Accounts.check_csrf(p, bad)


@pytest.mark.parametrize("permission", sorted(PERMISSIONS))
def test_every_permission_belongs_to_known_roles(permission):
    assert set(PERMISSIONS[permission]) <= set(ROLES)


@pytest.mark.parametrize("role,permission,allowed", [
    ("operator", "run.create", True), ("operator", "triage.basic", True), ("operator", "triage.suppress", False),
    ("operator", "export.create", False), ("operator", "audit.read", False), ("operator", "scope.approve", False),
    ("reviewer", "triage.verify", True), ("reviewer", "export.create", True), ("reviewer", "user.manage", False),
    ("admin", "user.manage", True), ("admin", "scope.approve", True), ("admin", "triage.basic", False),
])
def test_role_permissions(role, permission, allowed):
    p = Principal("u", "n", role, "t")
    assert p.can(permission) is allowed
    if not allowed:
        with pytest.raises(AuthError):
            p.require(permission)


def test_auth_events_are_audited(ws, accounts):
    accounts.login("alice", "alice-test-pass")
    actions = {r["action"] for r in ws.store.all("SELECT action FROM audit_event")}
    assert "user.create" in actions
