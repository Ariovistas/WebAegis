"""Worker isolation, retries, timeouts, cancellation and crash recovery."""

import os
import time

import pytest

from webaegis.jobs import Coordinator, reconcile, run_in_subprocess
from webaegis.snapshot import build_snapshot


@pytest.fixture
def hooks(monkeypatch):
    monkeypatch.setenv("WEBAEGIS_TEST_HOOKS", "1")
    monkeypatch.setenv("WEBAEGIS_ISOLATION", "subprocess")


@pytest.fixture
def job(tmp_path, fixtures_copy):
    m = build_snapshot(fixtures_copy / "sample-app", tmp_path / "staged")
    return {"adapter": "static", "staging": str(tmp_path / "staged"), "assets": [a.__dict__ for a in m.assets],
            "ctx": {}}


def test_subprocess_worker_runs_an_adapter(job):
    out = run_in_subprocess(job, timeout=30)
    assert out.status == "ok"
    assert out.result["evidence"] and out.result["isolation"].startswith("subprocess")


def test_worker_env_is_scrubbed(job, hooks, monkeypatch):
    monkeypatch.setenv("WEBAEGIS_PROBE_SECRET", "inert")
    out = run_in_subprocess({**job, "test_behavior": "env:WEBAEGIS_PROBE_SECRET"}, timeout=30)
    assert out.status == "ok"
    assert not any("adapter-error" in c["reason"] for c in out.result["coverage"])


def test_worker_network_is_denied(job, hooks):
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(0.5)
    try:
        out = run_in_subprocess({**job, "test_behavior": f"network:{srv.getsockname()[1]}"}, timeout=30)
        with pytest.raises(OSError):
            srv.accept()
    finally:
        srv.close()
    assert out.result["coverage"][0]["reason"].startswith("adapter-error")


def test_hang_is_killed_at_timeout(job, hooks):
    start = time.monotonic()
    out = run_in_subprocess({**job, "test_behavior": "hang"}, timeout=1.0)
    assert out.status == "timeout" and time.monotonic() - start < 10


def test_crash_is_reported(job, hooks):
    assert run_in_subprocess({**job, "test_behavior": "crash"}, timeout=30).status == "crashed"


def test_output_flood_is_capped(job, hooks):
    assert run_in_subprocess({**job, "test_behavior": "flood"}, timeout=30).status in ("output-too-large",
                                                                                       "bad-output")


def test_cancel_kills_worker(job, hooks):
    out = run_in_subprocess({**job, "test_behavior": "hang"}, timeout=30, should_cancel=lambda: True)
    assert out.status == "canceled"


def test_crashing_adapter_is_retried_then_marked_failed(ws, fixtures_copy, hooks):
    rid = ws.analyze(ws.snapshot(fixtures_copy / "sample-app"), test_behavior={"static": "crash"})
    run = ws.get_run(rid)
    assert run["status"] == "PARTIAL"
    attempts = ws.store.all("SELECT status FROM attempt WHERE run_id=? AND adapter='static'", rid)
    assert [a["status"] for a in attempts] == ["crashed", "crashed"]
    cov = [c for c in ws.coverage_summary(rid) if c["adapter"] == "static"][0]
    assert cov["state"] == "failed"
    assert ws.gate(rid).verdict in ("FAIL", "INCOMPLETE")


def test_timeout_does_not_publish_partial_results_as_complete(ws, fixtures_copy, hooks):
    ws.set_config("worker_timeout_seconds", 1)
    rid = ws.analyze(ws.snapshot(fixtures_copy / "sample-app-fixed"), test_behavior={"headers": "hang"})
    assert ws.get_run(rid)["status"] == "PARTIAL"
    assert ws.gate(rid).verdict == "INCOMPLETE"


def test_attempts_record_isolation(ws, fixtures_copy, monkeypatch):
    monkeypatch.setenv("WEBAEGIS_ISOLATION", "subprocess")
    rid = ws.analyze(ws.snapshot(fixtures_copy / "sample-app-fixed"), "source-only")
    rows = ws.store.all("SELECT isolation, status FROM attempt WHERE run_id=?", rid)
    assert rows and all(r["isolation"] == "subprocess" and r["status"] == "ok" for r in rows)


def test_reconcile_requeues_abandoned_runs(ws, fixtures_copy):
    rid = ws.queue_run(ws.snapshot(fixtures_copy / "sample-app-fixed"))
    with ws.store.transaction() as db:
        db.execute("UPDATE run SET status='RUNNING' WHERE id=?", (rid,))
        db.execute("INSERT INTO attempt(id, run_id, adapter, attempt_no, status, lease_token, lease_until, isolation, "
                   "started_at) VALUES ('att_x', ?, 'static', 1, 'running', 'l', '2000-01-01T00:00:00+00:00', "
                   "'inline', '2000-01-01T00:00:00+00:00')", (rid,))
    assert reconcile(ws) == [rid]
    assert ws.get_run(rid)["status"] == "QUEUED"
    assert ws.execute_run(rid) in ("COMPLETE", "PARTIAL")


def test_reconcile_leaves_live_leases_alone(ws, fixtures_copy):
    rid = ws.queue_run(ws.snapshot(fixtures_copy / "sample-app-fixed"))
    with ws.store.transaction() as db:
        db.execute("UPDATE run SET status='RUNNING' WHERE id=?", (rid,))
        db.execute("INSERT INTO attempt(id, run_id, adapter, attempt_no, status, lease_token, lease_until, isolation, "
                   "started_at) VALUES ('att_y', ?, 'static', 1, 'running', 'l', '2999-01-01T00:00:00+00:00', "
                   "'inline', '2000-01-01T00:00:00+00:00')", (rid,))
    assert reconcile(ws) == []


def test_capacity_limit(ws, fixtures_copy):
    from webaegis.workspace import CapacityError
    ws.set_config("max_queued_runs", 2)
    snap = ws.snapshot(fixtures_copy / "sample-app-fixed")
    ws.queue_run(snap)
    ws.queue_run(snap)
    with pytest.raises(CapacityError):
        ws.queue_run(snap)


def test_cancel_running_run_publishes_nothing(ws, fixtures_copy):
    rid = ws.queue_run(ws.snapshot(fixtures_copy / "sample-app"))
    with ws.store.transaction() as db:
        db.execute("UPDATE run SET cancel_requested=1 WHERE id=?", (rid,))
    assert ws.execute_run(rid) == "CANCELED"
    assert ws.findings(rid) == []


def test_coordinator_processes_queue(ws, fixtures_copy):
    rid = ws.queue_run(ws.snapshot(fixtures_copy / "sample-app-fixed"), "source-only")
    coord = Coordinator(ws.home, poll_seconds=0.05)
    coord.start()
    try:
        deadline = time.monotonic() + 30
        while ws.get_run(rid)["status"] in ("QUEUED", "RUNNING") and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        coord.stop()
    assert ws.get_run(rid)["status"] == "COMPLETE"


def test_inline_mode_from_environment():
    assert os.environ.get("WEBAEGIS_ISOLATION") in ("inline", "subprocess")
