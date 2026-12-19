import os
import shutil
from pathlib import Path

import pytest

from webaegis.workspace import Workspace

# Tests run adapters in-process by default; the isolation tests opt back into subprocesses.
os.environ.setdefault("WEBAEGIS_ISOLATION", "inline")

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "fixtures"
ADVISORIES = FIXTURES / "advisories" / "demo-advisories.json"
POLICY = {"fail_on_severity": "high", "min_confidence": "medium",
          "required_adapters": ["static", "secrets", "dependencies", "openapi", "headers"]}

# Inert values planted in fixtures/sample-app; they must never reach durable records or outputs.
PLANTED_SECRETS = ["wa-demo-3kq9Zr7Lm2Xv8Pt4Yw6Bn1Hc5Jd0Fs", "Inert-Demo-Pass-42"]


@pytest.fixture
def fixtures_copy(tmp_path) -> Path:
    dest = tmp_path / "fixtures"
    shutil.copytree(FIXTURES, dest)
    return dest


@pytest.fixture
def ws(tmp_path, fixtures_copy) -> Workspace:
    w = Workspace.init(tmp_path / ".webaegis", fixtures_copy / "advisories" / "demo-advisories.json")
    w.approve_scope(fixtures_copy, approved_by="tester", purpose="unit tests", days=1)
    yield w
    w.close()


@pytest.fixture
def two_runs(ws, fixtures_copy):
    base = ws.analyze(ws.snapshot(fixtures_copy / "sample-app"))
    fixed = ws.analyze(ws.snapshot(fixtures_copy / "sample-app-fixed"))
    return base, fixed


# Obviously fake test-only passwords (min length 10).
PASSWORDS = {"admin": "test-admin-pass-1", "rita": "test-review-pass-1", "otto": "test-operator-pass-1"}


@pytest.fixture
def api(tmp_path, fixtures_copy):
    """An app with three users and an approved fixture scope; returns a helper."""
    from fastapi.testclient import TestClient

    from webaegis.api import create_app

    home = tmp_path / ".webaegis"
    w = Workspace.init(home, fixtures_copy / "advisories" / "demo-advisories.json")
    w.accounts.create_user("admin", "admin", PASSWORDS["admin"], actor="setup")
    w.accounts.create_user("rita", "reviewer", PASSWORDS["rita"], actor="setup")
    w.accounts.create_user("otto", "operator", PASSWORDS["otto"], actor="setup")
    w.approve_scope(fixtures_copy, approved_by="admin", purpose="api tests", days=1, project="shopfront")
    w.close()
    app = create_app(home, start_coordinator=False)

    class Api:
        def __init__(self):
            self.app = app
            self.ws = app.state.ws
            self.fixtures = fixtures_copy

        def client(self, user: str | None = None):
            c = TestClient(app)
            if user:
                r = c.post("/api/v1/auth/login", json={"username": user, "password": PASSWORDS[user]})
                assert r.status_code == 200, r.text
                c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
            return c

        def run(self, c, folder: str, profile: str = "default") -> str:
            snap = c.post("/api/v1/snapshots", json={"project": "shopfront",
                                                     "root": str(fixtures_copy / folder)}).json()["id"]
            rid = c.post("/api/v1/runs", json={"snapshot_id": snap, "profile": profile}).json()["id"]
            self.ws.execute_run(rid)
            return rid

    yield Api()
    app.state.shutdown()
