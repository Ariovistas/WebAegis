import json
from datetime import timedelta

import pytest

from webaegis.cli import main
from webaegis.review import ReviewError
from webaegis.store import iso, utcnow

from conftest import PLANTED_SECRETS, POLICY


def test_baseline_fails_and_fixed_passes(ws, two_runs):
    base, fixed = two_runs
    assert ws.get_run(base)["status"] == "COMPLETE"
    assert ws.gate(base, POLICY).verdict == "FAIL"
    assert ws.gate(fixed, POLICY).verdict == "PASS"
    assert [f["rule_id"] for f in ws.findings(fixed)] == ["PY-WEAK-HASH"]


def test_repeated_runs_keep_finding_ids(ws, fixtures_copy, two_runs):
    base, _ = two_runs
    again = ws.analyze(ws.snapshot(fixtures_copy / "sample-app"))
    assert {f["id"] for f in ws.findings(base)} == {f["id"] for f in ws.findings(again)}


def test_comparison_separates_resolved_from_unchecked(ws, fixtures_copy, two_runs):
    base, fixed = two_runs
    c = ws.compare(base, fixed)
    assert c["compatible"] and c["new"] == [] and len(c["persistent"]) == 1
    assert len(c["candidate_resolved"]) == len(ws.findings(base)) - 1

    # Deleting a file must not count as fixing its findings.
    (fixtures_copy / "sample-app" / "app" / "payments.py").unlink()
    gone = ws.analyze(ws.snapshot(fixtures_copy / "sample-app"))
    c2 = ws.compare(base, gone)
    tls = [f["id"] for f in ws.findings(base) if f["rule_id"] == "PY-TLS-VERIFY-OFF"]
    assert tls and tls[0] in c2["indeterminate"]

    # Different profiles are not comparable.
    src_only = ws.analyze(ws.snapshot(fixtures_copy / "sample-app-fixed"), profile="source-only")
    assert ws.compare(base, src_only)["compatible"] is False


def test_missing_advisory_data_is_incomplete_not_clean(ws, fixtures_copy):
    ws.set_advisories(None)
    run = ws.analyze(ws.snapshot(fixtures_copy / "sample-app-fixed"))
    assert ws.get_run(run)["status"] == "PARTIAL"
    result = ws.gate(run, POLICY)
    assert result.verdict == "INCOMPLETE"
    assert any(r["code"] == "coverage-unavailable" for r in result.reasons)


def test_review_rules_and_exception_expiry(ws, two_runs):
    base, _ = two_runs
    target = next(f for f in ws.findings(base) if f["rule_id"] == "PY-EVAL")
    soon = iso(utcnow() + timedelta(days=30))

    with pytest.raises(ReviewError) as e:  # operators cannot accept risk
        ws.decide(target["id"], "accepted_risk", actor="op", role="operator", reason="x", expires_at=soon)
    assert e.value.code == "denied"
    with pytest.raises(ReviewError):  # exceptions need an expiry
        ws.decide(target["id"], "accepted_risk", actor="rv", role="reviewer", reason="x")
    ws.decide(target["id"], "confirmed", actor="op", role="operator", reason="reproduced", expected_revision=0)
    with pytest.raises(ReviewError) as e:  # stale revision
        ws.decide(target["id"], "fix_proposed", actor="op", role="operator", reason="x", expected_revision=0)
    assert e.value.code == "stale"
    with pytest.raises(ReviewError):  # verified_resolved needs comparison evidence
        ws.decide(target["id"], "verified_resolved", actor="rv", role="reviewer", reason="x")

    ws.decide(target["id"], "accepted_risk", actor="rv", role="reviewer", reason="internal tool only", expires_at=soon)
    now = [f for f in ws.findings(base) if f["id"] == target["id"]][0]
    assert now["suppressed"] is True
    later = utcnow() + timedelta(days=31)
    after_expiry = [f for f in ws.findings(base, at=later) if f["id"] == target["id"]][0]
    assert after_expiry["suppressed"] is False  # expired exception stops suppressing
    assert len(ws.get_finding(target["id"])["history"]) == 2  # history is kept


def test_verified_resolved_after_comparison(ws, two_runs):
    base, fixed = two_runs
    comp = ws.compare(base, fixed)
    fid = comp["candidate_resolved"][0]
    ws.decide(fid, "fix_proposed", actor="op", role="operator", reason="patched in fixed snapshot")
    f = ws.decide(fid, "verified_resolved", actor="rv", role="reviewer", reason="recheck clean", comparison_id=comp["id"])
    assert f["state"] == "verified_resolved"


def test_no_planted_secret_reaches_db_exports_or_api(ws, two_runs, tmp_path):
    from fastapi.testclient import TestClient

    from webaegis.api import create_app

    base, _ = two_runs
    outs = [ws.export(base, fmt, tmp_path / f"out.{fmt}", POLICY) for fmt in ("json", "sarif", "html")]
    ws.store.db.execute("PRAGMA wal_checkpoint(FULL)")
    blobs = [(ws.home / "webaegis.db").read_bytes()] + [p.read_bytes() for p in outs]
    ws.accounts.create_user("rev", "reviewer", "test-review-pass-9", actor="setup")
    app = create_app(ws.home, start_coordinator=False)
    client = TestClient(app)
    tok = client.post("/api/v1/auth/login", json={"username": "rev", "password": "test-review-pass-9"}).json()
    client.headers["X-CSRF-Token"] = tok["csrf_token"]
    blobs.append(client.get(f"/api/v1/runs/{base}/findings?limit=500").content)
    for fid in [f["id"] for f in ws.findings(base)]:
        blobs.append(client.get(f"/api/v1/findings/{fid}").content)
    exp = client.post(f"/api/v1/runs/{base}/exports", json={"format": "bundle"}).json()
    blobs.append(client.get(f"/api/v1/exports/{exp['id']}/download").content)
    for marker in PLANTED_SECRETS:
        assert all(marker.encode() not in b for b in blobs), marker
    sarif = json.loads(outs[1].read_text())
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]


def test_html_export_escapes_markup(ws, fixtures_copy, tmp_path):
    evil = fixtures_copy / "sample-app" / "web" / "<img src=x onerror=alert(1)>.js"
    evil.write_text("eval(x);\n")
    run = ws.analyze(ws.snapshot(fixtures_copy / "sample-app"))
    html = ws.export(run, "html", tmp_path / "r.html", POLICY).read_text()
    assert "<img src=x" not in html and "&lt;img src=x" in html


def test_audit_chain_detects_edits(ws, two_runs):
    ok, n, _ = ws.store.verify_audit()
    assert ok and n >= 5
    ws.store.db.execute("UPDATE audit_event SET actor='mallory' WHERE seq=2")
    ok, _, bad = ws.store.verify_audit()
    assert not ok and bad == 2


def test_cli_gate_exit_codes(ws, two_runs, tmp_path, capsys):
    base, fixed = two_runs
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(POLICY))
    home = str(ws.home)
    assert main(["--workspace", home, "gate", base, "--policy", str(policy)]) == 1
    assert main(["--workspace", home, "gate", fixed, "--policy", str(policy)]) == 0
    assert main(["--workspace", home, "gate", "run_nope", "--policy", str(policy)]) == 3
    out = capsys.readouterr().out
    assert "GATE: FAIL" in out and "GATE: PASS" in out


def test_demo_command_runs_end_to_end(tmp_path, capsys):
    assert main(["--workspace", str(tmp_path / ".webaegis"), "demo"]) == 0
    out = capsys.readouterr().out
    assert "GATE: FAIL" in out and "GATE: PASS" in out and "GATE: INCOMPLETE" in out
