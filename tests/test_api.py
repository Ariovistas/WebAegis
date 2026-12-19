"""HTTP API: authentication, roles, CSRF, transport guards and the full review journey."""

import pytest

from conftest import PASSWORDS


def test_health_and_index_are_public(api):
    c = api.client()
    assert c.get("/api/v1/health").json()["status"] == "ok"
    page = c.get("/")
    assert page.status_code == 200
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    assert page.headers["x-frame-options"] == "DENY"


def test_everything_else_needs_a_session(api):
    c = api.client()
    for path in ("/api/v1/runs", "/api/v1/projects", "/api/v1/audit", "/api/v1/stats", "/api/v1/policy"):
        assert c.get(path).status_code == 401, path


def test_login_failures_and_session(api):
    c = api.client()
    bad = c.post("/api/v1/auth/login", json={"username": "rita", "password": "wrong-password-0"})
    assert bad.status_code == 401
    unknown = c.post("/api/v1/auth/login", json={"username": "nobody", "password": "wrong-password-0"})
    assert unknown.status_code == 401 and unknown.json()["detail"] == bad.json()["detail"]
    ok = c.post("/api/v1/auth/login", json={"username": "rita", "password": PASSWORDS["rita"]})
    assert ok.status_code == 200
    cookie = ok.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    me = c.get("/api/v1/auth/session").json()
    assert me["role"] == "reviewer" and "triage.verify" in me["permissions"]


def test_lockout_after_repeated_failures(api):
    c = api.client()
    for _ in range(5):
        c.post("/api/v1/auth/login", json={"username": "otto", "password": "nope-nope-nope"})
    r = c.post("/api/v1/auth/login", json={"username": "otto", "password": PASSWORDS["otto"]})
    assert r.status_code in (401, 429)


def test_logout_ends_the_session(api):
    c = api.client("otto")
    assert c.post("/api/v1/auth/logout").status_code == 200
    assert c.get("/api/v1/runs").status_code == 401


def test_cookie_requests_need_csrf_but_bearer_does_not(api):
    c = api.client("otto")
    token = c.headers.pop("X-CSRF-Token")
    snap = {"project": "shopfront", "root": str(api.fixtures / "sample-app")}
    assert c.post("/api/v1/snapshots", json=snap).status_code == 403
    c.headers["X-CSRF-Token"] = "not-the-token"
    assert c.post("/api/v1/snapshots", json=snap).status_code == 403
    c.headers["X-CSRF-Token"] = token
    assert c.post("/api/v1/snapshots", json=snap).status_code == 201

    b = api.client()
    tok = b.post("/api/v1/auth/login", json={"username": "otto", "password": PASSWORDS["otto"],
                                             "want_token": True}).json()["token"]
    b.cookies.clear()
    r = b.post("/api/v1/snapshots", json=snap, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 201


def test_host_origin_and_size_guards(api):
    c = api.client("otto")
    assert c.get("/api/v1/runs", headers={"Host": "evil.example"}).status_code == 400
    r = c.post("/api/v1/projects", json={"name": "x1"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    big = c.post("/api/v1/snapshots", content=b"x" * (1024 * 1024 + 10),
                 headers={"Content-Type": "application/json"})
    assert big.status_code == 413


@pytest.mark.parametrize("user,path,body,status", [
    ("otto", "/api/v1/projects", {"name": "nope-project"}, 403),
    ("rita", "/api/v1/projects", {"name": "nope-project"}, 403),
    ("admin", "/api/v1/projects", {"name": "new-project"}, 201),
    ("otto", "/api/v1/users", {"username": "x", "role": "operator", "password": "long-enough-pass"}, 403),
    ("admin", "/api/v1/users", {"username": "neo", "role": "operator", "password": "long-enough-pass"}, 201),
    ("admin", "/api/v1/users", {"username": "neo2", "role": "root", "password": "long-enough-pass"}, 422),
])
def test_role_matrix(api, user, path, body, status):
    assert api.client(user).post(path, json=body).status_code == status


def test_reviewers_and_admins_read_audit_operators_do_not(api):
    assert api.client("otto").get("/api/v1/audit").status_code == 403
    assert api.client("rita").get("/api/v1/audit").status_code == 200
    v = api.client("admin").get("/api/v1/audit/verify").json()
    assert v["ok"] and v["events"] > 0


def test_meta_and_rules(api):
    c = api.client("otto")
    meta = c.get("/api/v1/meta").json()
    assert "default" in meta["profiles"] and "passive" in meta["profiles"]["default"]
    rules = c.get("/api/v1/rules").json()
    assert len(rules) >= 80
    assert all({"id", "adapter", "severity", "title"} <= set(r) for r in rules)


def test_full_journey(api):
    otto, rita = api.client("otto"), api.client("rita")
    base = api.run(otto, "sample-app")
    fixed = api.run(otto, "sample-app-fixed")

    runs = otto.get("/api/v1/runs").json()["items"]
    assert [r["id"] for r in runs][:2] == [fixed, base]
    run = otto.get(f"/api/v1/runs/{base}").json()
    assert run["status"] in ("COMPLETE", "PARTIAL") and run["progress"]
    cov = otto.get(f"/api/v1/runs/{base}/coverage").json()
    assert {c["adapter"] for c in cov["summary"]} == {"static", "secrets", "dependencies", "openapi",
                                                       "headers", "passive"}

    gate = otto.post("/api/v1/gates", json={"run_id": base}).json()
    assert gate["verdict"] == "FAIL" and gate["exit_code"] == 1
    assert otto.post("/api/v1/gates", json={"run_id": fixed}).json()["verdict"] == "PASS"
    assert otto.get(f"/api/v1/runs/{base}/gates").json()

    findings = otto.get(f"/api/v1/runs/{base}/findings?limit=500").json()
    assert findings["total"] > 10
    f = findings["items"][0]
    detail = otto.get(f"/api/v1/findings/{f['id']}").json()
    assert detail["evidence_digest"] and detail["message"] and detail["history"] == []

    ok = otto.post(f"/api/v1/findings/{f['id']}/decisions",
                   json={"state": "confirmed", "reason": "seen", "expected_revision": 0})
    assert ok.status_code == 201 and ok.json()["revision"] == 1
    stale = otto.post(f"/api/v1/findings/{f['id']}/decisions",
                      json={"state": "fix_proposed", "reason": "x", "expected_revision": 0})
    assert stale.status_code == 409

    # Operators cannot suppress; reviewers can, with an expiry.
    denied = otto.post(f"/api/v1/findings/{f['id']}/decisions",
                       json={"state": "accepted_risk", "reason": "ok", "expected_revision": 1,
                             "expires_at": "2099-01-01T00:00:00+00:00"})
    assert denied.status_code == 403
    comp = otto.post("/api/v1/comparisons", json={"baseline_run": base, "candidate_run": fixed}).json()
    assert comp["compatible"] and comp["candidate_resolved"]
    assert otto.get(f"/api/v1/comparisons/{comp['id']}").json()["id"] == comp["id"]

    # Reviewer exports; operator cannot.
    assert otto.post(f"/api/v1/runs/{base}/exports", json={"format": "sarif"}).status_code == 403
    exp = rita.post(f"/api/v1/runs/{base}/exports", json={"format": "sarif"})
    assert exp.status_code == 201
    dl = rita.get(f"/api/v1/exports/{exp.json()['id']}/download")
    assert dl.status_code == 200 and "attachment" in dl.headers["content-disposition"]
    assert dl.json()["version"] == "2.1.0"
    assert rita.get("/api/v1/exports").json()


def test_findings_filters_and_paging(api):
    c = api.client("otto")
    base = api.run(c, "sample-app")
    all_ = c.get(f"/api/v1/runs/{base}/findings?limit=500").json()
    high = c.get(f"/api/v1/runs/{base}/findings?severity=high&limit=500").json()
    assert 0 < high["total"] < all_["total"]
    assert all(f["severity"] in ("high", "critical") for f in high["items"])
    static = c.get(f"/api/v1/runs/{base}/findings?adapter=static&limit=500").json()
    assert static["items"] and all(f["adapter"] == "static" for f in static["items"])
    page1 = c.get(f"/api/v1/runs/{base}/findings?limit=5").json()
    page2 = c.get(f"/api/v1/runs/{base}/findings?limit=5&cursor={page1['next_cursor']}").json()
    assert len(page1["items"]) == 5 and page1["items"][0]["id"] != page2["items"][0]["id"]


def test_idempotent_run_creation(api):
    c = api.client("otto")
    snap = c.post("/api/v1/snapshots", json={"project": "shopfront",
                                             "root": str(api.fixtures / "sample-app")}).json()["id"]
    h = {"Idempotency-Key": "k-123"}
    a = c.post("/api/v1/runs", json={"snapshot_id": snap}, headers=h).json()
    b = c.post("/api/v1/runs", json={"snapshot_id": snap}, headers=h).json()
    assert a["id"] == b["id"]
    other = c.post("/api/v1/runs", json={"snapshot_id": snap, "profile": "source-only"}, headers=h)
    assert other.status_code == 409


def test_cancel_queued_run(api):
    c = api.client("otto")
    snap = c.post("/api/v1/snapshots", json={"project": "shopfront",
                                             "root": str(api.fixtures / "sample-app")}).json()["id"]
    rid = c.post("/api/v1/runs", json={"snapshot_id": snap}).json()["id"]
    assert c.post(f"/api/v1/runs/{rid}/cancel").status_code == 202
    assert c.get(f"/api/v1/runs/{rid}").json()["status"] == "CANCELED"
    gate = c.post("/api/v1/gates", json={"run_id": rid}).json()
    assert gate["verdict"] == "CANCELED" and gate["exit_code"] == 4


def test_snapshot_outside_scope_is_refused(api, tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "a.py").write_text("x = 1\n")
    r = api.client("otto").post("/api/v1/snapshots", json={"project": "shopfront", "root": str(outside)})
    assert r.status_code in (403, 422)


def test_policy_update_is_admin_only_and_versioned(api):
    admin, otto = api.client("admin"), api.client("otto")
    pol = otto.get("/api/v1/policy").json()
    new = {**pol["policy"], "fail_on_severity": "critical"}
    assert otto.put("/api/v1/policy", json=new).status_code == 403
    r = admin.put("/api/v1/policy", json=new)
    assert r.status_code == 200 and r.json()["policy"]["fail_on_severity"] == "critical"
    assert admin.put("/api/v1/policy", json={**new, "bogus": 1}).status_code == 422
    assert len(otto.get("/api/v1/policy").json()["history"]) >= 1


def test_scope_revoke_cancels_queued_runs(api):
    admin, otto = api.client("admin"), api.client("otto")
    snap = otto.post("/api/v1/snapshots", json={"project": "shopfront",
                                                "root": str(api.fixtures / "sample-app")}).json()["id"]
    rid = otto.post("/api/v1/runs", json={"snapshot_id": snap}).json()["id"]
    scope = admin.get("/api/v1/scopes").json()[0]["id"]
    out = admin.post(f"/api/v1/scopes/{scope}/revoke").json()
    assert rid in out["runs_canceled"]
    assert otto.get(f"/api/v1/runs/{rid}").json()["status"] == "CANCELED"


def test_disabled_user_cannot_log_in(api):
    admin = api.client("admin")
    assert admin.post("/api/v1/users/otto/disable").status_code == 200
    r = api.client().post("/api/v1/auth/login", json={"username": "otto", "password": PASSWORDS["otto"]})
    assert r.status_code == 401


def test_unknown_ids_give_404(api):
    c = api.client("otto")
    for path in ("/api/v1/runs/run_nope", "/api/v1/findings/fnd_nope", "/api/v1/snapshots/snp_nope",
                 "/api/v1/comparisons/cmp_nope"):
        assert c.get(path).status_code == 404, path


def test_openapi_docs_available(api):
    spec = api.client().get("/api/openapi.json").json()
    assert "/api/v1/runs" in spec["paths"]
