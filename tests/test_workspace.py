"""Projects, scopes, exceptions, associations, policy options and workspace stats."""

import shutil
from datetime import timedelta

import pytest

from webaegis.policy import validate_policy
from webaegis.review import ReviewError
from webaegis.snapshot import SnapshotError
from webaegis.store import iso, utcnow
from webaegis.workspace import Conflict, NotFound, Workspace


def test_projects_are_created_and_listed(ws):
    pid = ws.create_project("billing", actor="t", description="ledger team")
    names = [p["name"] for p in ws.list_projects()]
    assert "billing" in names and ws.get_project("billing")["id"] == pid
    with pytest.raises(Conflict):
        ws.create_project("billing", actor="t")
    with pytest.raises(NotFound):
        ws.get_project("nope")


def test_scope_needs_purpose_and_sane_days(ws, fixtures_copy):
    with pytest.raises(ValueError):
        ws.approve_scope(fixtures_copy, "t", "  ")
    with pytest.raises(ValueError):
        ws.approve_scope(fixtures_copy, "t", "p", days=400)


def test_scope_reapproval_supersedes(ws, fixtures_copy):
    first = ws.list_scopes()[0]["id"]
    second = ws.approve_scope(fixtures_copy, "t", "renewal", days=2)
    scopes = {s["id"]: s for s in ws.list_scopes()}
    assert not scopes[first]["active"] and scopes[second]["active"]
    assert scopes[second]["revision"] == scopes[first]["revision"] + 1


def test_source_roots_limit_scopes(tmp_path, fixtures_copy):
    w = Workspace.init(tmp_path / "w", None, source_roots=[str(fixtures_copy / "sample-app")])
    w.approve_scope(fixtures_copy / "sample-app", "t", "ok")
    with pytest.raises(SnapshotError):
        w.approve_scope(fixtures_copy / "ledger-api", "t", "outside")
    w.close()


def test_expired_scope_blocks_snapshots(ws, fixtures_copy):
    with ws.store.transaction() as db:
        db.execute("UPDATE scope SET expires_at=?", (iso(utcnow() - timedelta(minutes=1)),))
    with pytest.raises(SnapshotError):
        ws.snapshot(fixtures_copy / "sample-app")


def test_revoked_scope_blocks_snapshots(ws, fixtures_copy):
    ws.revoke_scope(ws.list_scopes()[0]["id"], "t")
    with pytest.raises(SnapshotError):
        ws.snapshot(fixtures_copy / "sample-app")
    with pytest.raises(NotFound):
        ws.revoke_scope(ws.list_scopes()[0]["id"], "t")


def test_project_scopes_do_not_leak(ws, fixtures_copy):
    ws.create_project("other", actor="t")
    with pytest.raises(SnapshotError):
        ws.snapshot(fixtures_copy / "sample-app", project="other")


def test_expired_exception_stops_suppressing(ws, two_runs):
    base, _ = two_runs
    f = ws.findings(base)[-1]
    soon = iso(utcnow() + timedelta(days=1))
    ws.decide(f["id"], "accepted_risk", actor="r", role="reviewer", reason="tracked", expires_at=soon)
    exc = ws.exceptions()
    assert [e["id"] for e in exc] == [f["id"]] and not exc[0]["expired"]
    later = utcnow() + timedelta(days=2)
    assert ws.exceptions(at=later)[0]["expired"]
    assert ws.get_finding(f["id"])["state"] == "accepted_risk"
    now_row = [x for x in ws.findings(base) if x["id"] == f["id"]][0]
    later_row = [x for x in ws.findings(base, at=later) if x["id"] == f["id"]][0]
    assert now_row["suppressed"] and not later_row["suppressed"]


def test_exception_needs_timezone(ws, two_runs):
    f = ws.findings(two_runs[0])[0]
    with pytest.raises(ReviewError):
        ws.decide(f["id"], "false_positive", actor="r", role="reviewer", reason="x", expires_at="2027-01-01T00:00:00")


def test_stale_revision_is_refused(ws, two_runs):
    f = ws.findings(two_runs[0])[0]
    ws.decide(f["id"], "confirmed", actor="a", role="operator", reason="x")
    with pytest.raises(ReviewError):
        ws.decide(f["id"], "fix_proposed", actor="b", role="operator", reason="y", expected_revision=0)


def test_verified_resolved_needs_comparison(ws, two_runs):
    base, fixed = two_runs
    comp = ws.compare(base, fixed)
    fid = comp["candidate_resolved"][0]
    ws.decide(fid, "fix_proposed", actor="o", role="operator", reason="patched")
    with pytest.raises(ReviewError):
        ws.decide(fid, "verified_resolved", actor="r", role="reviewer", reason="gone")
    done = ws.decide(fid, "verified_resolved", actor="r", role="reviewer", reason="gone", comparison_id=comp["id"])
    assert done["state"] == "verified_resolved"


def test_regression_reopens_verified_finding(ws, fixtures_copy, two_runs):
    base, fixed = two_runs
    comp = ws.compare(base, fixed)
    fid = comp["candidate_resolved"][0]
    ws.decide(fid, "fix_proposed", actor="o", role="operator", reason="patched")
    ws.decide(fid, "verified_resolved", actor="r", role="reviewer", reason="gone", comparison_id=comp["id"])
    again = ws.analyze(ws.snapshot(fixtures_copy / "sample-app"))
    assert fid in {f["id"] for f in ws.findings(again)}
    assert ws.get_finding(fid)["state"] == "open"


def test_moved_file_gives_association(ws, fixtures_copy):
    src = fixtures_copy / "sample-app"
    base = ws.analyze(ws.snapshot(src))
    target = next(p for p in (src / "app").glob("*.py") if "eval(" in p.read_text() or "subprocess" in p.read_text())
    (src / "app" / "v2").mkdir()
    shutil.move(target, src / "app" / "v2" / target.name)
    cand = ws.analyze(ws.snapshot(src))
    comp = ws.compare(base, cand)
    assert comp["associations"], comp
    a = comp["associations"][0]
    with pytest.raises(ReviewError):
        ws.decide_association(a["id"], True, actor="o", role="operator")
    out = ws.decide_association(a["id"], True, actor="r", role="reviewer")
    assert out["state"] == "accepted"
    with pytest.raises(ReviewError):
        ws.decide_association(a["id"], False, actor="r", role="reviewer")


def test_incompatible_comparison_is_flagged(ws, fixtures_copy):
    a = ws.analyze(ws.snapshot(fixtures_copy / "sample-app"))
    b = ws.analyze(ws.snapshot(fixtures_copy / "sample-app-fixed"), "source-only")
    comp = ws.compare(a, b)
    assert not comp["compatible"] and comp["problems"]


def test_policy_ignore_rules(ws, two_runs):
    base, _ = two_runs
    rules = {f["rule_id"] for f in ws.findings(base) if f["severity"] in ("high", "critical")}
    pol = {"ignore_rules": [{"rule": r, "reason": "demo"} for r in sorted(rules)],
           "required_adapters": ["static"]}
    assert ws.gate(base, pol).verdict == "PASS"


@pytest.mark.parametrize("bad", [
    {"ignore_rules": [{"rule": "PY-*", "reason": "x"}]},
    {"ignore_rules": [{"rule": "PY-EVAL", "reason": " "}]},
    {"ignore_rules": [{"rule": "PY-EVAL"}]},
    {"new_findings_only": "yes"},
    {"max_advisory_age_days": -1},
    {"min_confidence": "certain"},
    {"required_adapters": "static"},
    {"surprise": 1},
])
def test_policy_validation(bad):
    with pytest.raises(ValueError):
        validate_policy(bad)


def test_new_findings_only(ws, two_runs):
    base, fixed = two_runs
    pol = {"new_findings_only": True, "required_adapters": ["static"]}
    assert ws.gate(base, pol).verdict == "INCOMPLETE"
    assert ws.gate(base, pol, baseline_run=base).verdict == "PASS"


def test_policy_revisions_are_kept(ws):
    r1 = ws.save_policy({"fail_on_severity": "critical"}, actor="a")
    r2 = ws.save_policy({"fail_on_severity": "medium"}, actor="a")
    assert ws.current_policy()[0] == r2 and r1 != r2
    assert [p["id"] for p in ws.policy_revisions()][-2:] == [r1, r2]


def test_gate_history_records_policy_digest(ws, two_runs):
    base, _ = two_runs
    ws.gate(base)
    hist = ws.gate_history(base)
    assert hist and hist[-1]["verdict"] == "FAIL" and hist[-1]["policy_digest"]


def test_stats(ws, two_runs):
    s = ws.stats()
    assert s["projects"] >= 1 and s["findings"] > 0 and s["runs"]["COMPLETE"] == 2
    assert s["audit_events"] > 0 and s["schema_version"] >= 2


def test_audit_events_paging(ws, two_runs):
    first = ws.audit_events(limit=5)
    assert len(first) == 5
    older = ws.audit_events(limit=5, before=first[-1]["seq"])
    assert older and older[0]["seq"] < first[-1]["seq"]


def test_run_progress_lists_adapters(ws, two_runs):
    prog = ws.run_progress(two_runs[0])
    assert {p["adapter"] for p in prog} >= {"static", "secrets"}
