"""Local accounts, sessions, CSRF and the role matrix (plan capability C017).

* Passwords are hashed with scrypt (Python's ``hashlib.scrypt``, OpenSSL-backed) and a
  per-user random salt. Hashes are never logged, exported or returned by the API.
* Sessions are server-side. The browser holds a random token in an HttpOnly,
  SameSite=Strict cookie; the database stores only its SHA-256. Logout revokes it.
* Every state-changing request needs the session's CSRF token in ``X-CSRF-Token``.
* Repeated failed logins for one user name are throttled.

The service is meant for one local workspace on a trusted machine (loopback by
default). It is not a multi-tenant internet deployment.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import timedelta

from .store import Store, iso, new_id, parse_ts, utcnow

ROLES = ("operator", "reviewer", "admin")
SESSION_HOURS = 12
MAX_FAILURES = 5
FAILURE_WINDOW_MINUTES = 15
_SCRYPT = {"n": 2**14, "r": 8, "p": 1}

# Permission -> roles allowed. Admin manages the workspace but cannot suppress findings
# (separation of duties); only reviewers accept risk, mark false positives or verify fixes.
PERMISSIONS: dict[str, set[str]] = {
    "read": {"operator", "reviewer", "admin"},
    "project.create": {"admin"},
    "scope.approve": {"admin"},
    "scope.revoke": {"admin"},
    "snapshot.create": {"operator", "reviewer", "admin"},
    "run.create": {"operator", "reviewer", "admin"},
    "run.cancel": {"operator", "reviewer", "admin"},
    "comparison.create": {"operator", "reviewer", "admin"},
    "gate.evaluate": {"operator", "reviewer", "admin"},
    "triage.basic": {"operator", "reviewer"},
    "triage.suppress": {"reviewer"},
    "triage.verify": {"reviewer"},
    "association.decide": {"reviewer"},
    "export.create": {"reviewer", "admin"},
    "export.read": {"reviewer", "admin"},
    "audit.read": {"reviewer", "admin"},
    "policy.update": {"admin"},
    "user.manage": {"admin"},
    "maintenance": {"admin"},
}


class AuthError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code  # unauthenticated | denied | throttled | invalid


@dataclass(frozen=True)
class Principal:
    user_id: str
    username: str
    role: str
    csrf_token: str = ""

    def can(self, permission: str) -> bool:
        return self.role in PERMISSIONS.get(permission, set())

    def require(self, permission: str) -> None:
        if not self.can(permission):
            raise AuthError("denied", f"the {self.role} role cannot do this ({permission})")


def hash_password(password: str, salt: bytes | None = None) -> str:
    if len(password) < 10:
        raise AuthError("invalid", "passwords must be at least 10 characters")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, maxmem=64 * 1024 * 1024, **_SCRYPT)
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"scrypt${_SCRYPT['n']}${_SCRYPT['r']}${_SCRYPT['p']}${b64(salt)}${b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(hash_b64)
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=int(n), r=int(r), p=int(p),
                             dklen=len(expected), maxmem=64 * 1024 * 1024)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, expected)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


_DUMMY: list[str] = []


def _dummy_hash() -> str:
    if not _DUMMY:
        _DUMMY.append(hash_password(secrets.token_urlsafe(16)))
    return _DUMMY[0]


class Accounts:
    def __init__(self, store: Store, session_hours: float = SESSION_HOURS):
        self.store = store
        self.session_hours = float(session_hours)

    # --- users -----------------------------------------------------------------------
    def create_user(self, username: str, role: str, password: str, actor: str = "local") -> dict:
        username = username.strip().lower()
        if not username or len(username) > 40 or not username.replace("-", "").replace("_", "").replace(".", "").isalnum():
            raise AuthError("invalid", "user names use letters, digits, '.', '-' and '_' (max 40)")
        if role not in ROLES:
            raise AuthError("invalid", f"role must be one of {', '.join(ROLES)}")
        if self.store.one("SELECT 1 FROM user WHERE username=?", username):
            raise AuthError("invalid", f"user '{username}' already exists")
        uid = new_id("usr")
        with self.store.transaction() as db:
            db.execute("INSERT INTO user VALUES (?,?,?,?,?,?)",
                       (uid, username, role, hash_password(password), iso(utcnow()), None))
            self.store.audit(actor, "user.create", uid, {"username": username, "role": role})
        return self.get_user(uid)

    def get_user(self, uid: str) -> dict:
        row = self.store.one("SELECT id, username, role, created_at, disabled_at FROM user WHERE id=?", uid)
        if not row:
            raise AuthError("invalid", "unknown user")
        return dict(row)

    def list_users(self) -> list[dict]:
        return [dict(r) for r in self.store.all(
            "SELECT id, username, role, created_at, disabled_at FROM user ORDER BY username")]

    def set_password(self, username: str, password: str, actor: str = "local") -> None:
        row = self.store.one("SELECT id FROM user WHERE username=?", username.lower())
        if not row:
            raise AuthError("invalid", "unknown user")
        with self.store.transaction() as db:
            db.execute("UPDATE user SET password_hash=? WHERE id=?", (hash_password(password), row["id"]))
            db.execute("UPDATE session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                       (iso(utcnow()), row["id"]))
            self.store.audit(actor, "user.password_reset", row["id"])

    def disable_user(self, username: str, actor: str = "local") -> None:
        row = self.store.one("SELECT id FROM user WHERE username=? AND disabled_at IS NULL", username.lower())
        if not row:
            raise AuthError("invalid", "unknown or already disabled user")
        with self.store.transaction() as db:
            now = iso(utcnow())
            db.execute("UPDATE user SET disabled_at=? WHERE id=?", (now, row["id"]))
            db.execute("UPDATE session SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", (now, row["id"]))
            self.store.audit(actor, "user.disable", row["id"])

    # --- sessions --------------------------------------------------------------------
    def _throttled(self, username: str) -> bool:
        since = iso(utcnow() - timedelta(minutes=FAILURE_WINDOW_MINUTES))
        last_ok = self.store.one("SELECT MAX(ts) t FROM login_attempt WHERE username=? AND ok=1", username)["t"]
        floor = max(since, last_ok) if last_ok else since
        n = self.store.one("SELECT COUNT(*) n FROM login_attempt WHERE username=? AND ok=0 AND ts>=?",
                           username, floor)["n"]
        return n >= MAX_FAILURES

    def login(self, username: str, password: str) -> tuple[str, Principal]:
        username = (username or "").strip().lower()[:40]
        if self._throttled(username):
            raise AuthError("throttled", "too many failed sign-ins; wait a few minutes")
        row = self.store.one("SELECT * FROM user WHERE username=? AND disabled_at IS NULL", username)
        # verify against a dummy hash for unknown users so timing does not reveal who exists
        ok = verify_password(password or "", row["password_hash"] if row else _dummy_hash()) and bool(row)
        with self.store.transaction() as db:
            db.execute("INSERT INTO login_attempt VALUES (?,?,?)", (username, iso(utcnow()), int(ok)))
            if not ok:
                self.store.audit(username or "(blank)", "auth.login_failed", "-")
        if not ok:
            raise AuthError("unauthenticated", "wrong user name or password")
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = utcnow()
        with self.store.transaction() as db:
            db.execute("INSERT INTO session VALUES (?,?,?,?,?,?)",
                       (_token_hash(token), row["id"], csrf, iso(now), iso(now + timedelta(hours=self.session_hours)), None))
            self.store.audit(row["username"], "auth.login", row["id"])
        return token, Principal(row["id"], row["username"], row["role"], csrf)

    def principal(self, token: str | None) -> Principal:
        if not token:
            raise AuthError("unauthenticated", "sign in first")
        row = self.store.one(
            """SELECT s.*, u.username, u.role, u.disabled_at FROM session s JOIN user u ON u.id=s.user_id
               WHERE s.token_hash=?""", _token_hash(token))
        if not row or row["revoked_at"] or row["disabled_at"] or parse_ts(row["expires_at"]) <= utcnow():
            raise AuthError("unauthenticated", "your session has ended; sign in again")
        return Principal(row["user_id"], row["username"], row["role"], row["csrf_token"])

    def logout(self, token: str) -> None:
        with self.store.transaction() as db:
            db.execute("UPDATE session SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",
                       (iso(utcnow()), _token_hash(token)))

    @staticmethod
    def check_csrf(principal: Principal, header_value: str | None) -> None:
        if not header_value or not hmac.compare_digest(header_value, principal.csrf_token):
            raise AuthError("denied", "missing or wrong CSRF token")
