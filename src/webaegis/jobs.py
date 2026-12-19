"""Run execution: attempts, leases, worker isolation, timeouts, retries and cancel (C003).

A run is a queue entry (``QUEUED``) plus one *attempt* per planned adapter. The executor
claims the run, then runs each adapter in its own worker process (``isolation:
subprocess``) or, for fast unit tests, in-process (``isolation: inline``). Results flow
back as JSON; only the coordinator writes to the database, and it commits a run's
evidence, coverage and findings in one transaction at the end.

Failure handling:

* a worker that crashes or prints something that is not a valid result is retried once;
* a worker that runs past its time limit is killed (the whole process group) and its
  adapter is recorded as ``failed: timeout`` - not retried, since it would time out again;
* a worker whose output passes the size cap is killed and recorded as ``failed``;
* cancel (by a user, or because the project's scope was revoked) kills the current
  worker, skips the rest, and ends the run ``CANCELED`` with nothing published;
* on startup, runs left ``RUNNING`` by a dead coordinator have their attempts marked
  ``abandoned`` and go back to ``QUEUED`` (or ``FAILED`` after too many tries).
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import timedelta

from .contract import AdapterResult, Coverage
from .store import iso, new_id, parse_ts, utcnow

MAX_OUTPUT = 16 * 1024 * 1024
MAX_ATTEMPTS = 2
MAX_RUN_CLAIMS = 3


@dataclass
class WorkerOutcome:
    status: str  # ok | timeout | canceled | crashed | bad-output | output-too-large
    result: dict | None = None
    detail: str = ""


def _scrubbed_env(scratch: str) -> dict:
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "HOME": scratch, "TMPDIR": scratch, "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1"}
    if os.environ.get("WEBAEGIS_TEST_HOOKS") == "1":
        env["WEBAEGIS_TEST_HOOKS"] = "1"
    return env


def _kill(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, AttributeError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    proc.wait()


def run_in_subprocess(job: dict, timeout: float, should_cancel=lambda: False,
                      max_output: int = MAX_OUTPUT) -> WorkerOutcome:
    scratch = tempfile.mkdtemp(prefix="webaegis-worker-")
    try:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-m", "webaegis.worker"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, cwd=scratch, env=_scrubbed_env(scratch), start_new_session=True)
        chunks: list[bytes] = []
        size = [0]
        overflow = threading.Event()

        def reader():
            while True:
                block = proc.stdout.read(65536)
                if not block:
                    return
                size[0] += len(block)
                if size[0] > max_output:
                    overflow.set()
                    return
                chunks.append(block)

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        try:
            proc.stdin.write(json.dumps(job).encode())
            proc.stdin.close()
        except BrokenPipeError:
            pass
        deadline = time.monotonic() + timeout
        outcome = None
        while proc.poll() is None:
            if overflow.is_set():
                outcome = WorkerOutcome("output-too-large", detail=f"output exceeded {max_output} bytes")
            elif time.monotonic() > deadline:
                outcome = WorkerOutcome("timeout", detail=f"exceeded {timeout:g}s")
            elif should_cancel():
                outcome = WorkerOutcome("canceled", detail="canceled")
            if outcome:
                _kill(proc)
                t.join(2)
                return outcome
            time.sleep(0.02)
        t.join(5)
        if overflow.is_set():
            return WorkerOutcome("output-too-large", detail=f"output exceeded {max_output} bytes")
        if proc.returncode != 0:
            return WorkerOutcome("crashed", detail=f"worker exited with {proc.returncode}")
        try:
            data = json.loads(b"".join(chunks))
            AdapterResult.model_validate({k: v for k, v in data.items() if k != "isolation"})
        except Exception:
            return WorkerOutcome("bad-output", detail="worker output was not a valid adapter result")
        return WorkerOutcome("ok", data)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def run_inline(job: dict) -> WorkerOutcome:
    from .worker import run_job

    return WorkerOutcome("ok", run_job(job, isolation="inline"))


class RunExecutor:
    """Executes one claimed run for a Workspace. Used by the CLI (synchronously) and by
    the API's background coordinator thread (which owns its own Workspace connection)."""

    def __init__(self, ws):
        self.ws = ws
        self.store = ws.store

    # --- helpers ------------------------------------------------------------------------
    def _cancel_reason(self, run_id: str) -> str | None:
        row = self.store.one(
            """SELECT r.cancel_requested, s.revoked_at FROM run r JOIN snapshot sn ON sn.id=r.snapshot_id
               JOIN scope s ON s.id=sn.scope_id WHERE r.id=?""", run_id)
        if row["revoked_at"]:
            return "scope revoked"
        if row["cancel_requested"]:
            return "canceled by request"
        return None

    def claim(self, run_id: str) -> bool:
        with self.store.transaction() as db:
            n = db.execute("UPDATE run SET status='RUNNING', started_at=? WHERE id=? AND status='QUEUED'",
                           (iso(utcnow()), run_id)).rowcount
            if n:
                self.store.audit("system", "run.claim", run_id)
        return bool(n)

    # --- main -----------------------------------------------------------------------------
    def execute(self, run_id: str, test_behavior: dict | None = None) -> str:
        if not self.claim(run_id):
            return self.store.one("SELECT status FROM run WHERE id=?", run_id)["status"]
        run = self.store.one("SELECT * FROM run WHERE id=?", run_id)
        snap = self.ws.get_snapshot(run["snapshot_id"])
        scope = self.store.one("SELECT fixture_profile FROM scope WHERE id=?", snap["scope_id"])
        planned = list(json.loads(run["adapters_json"]))
        cfg = self.ws.config
        isolation = os.environ.get("WEBAEGIS_ISOLATION") or cfg.get("isolation", "subprocess")
        timeout = float(cfg.get("worker_timeout_seconds", 120))
        ctx = {"advisories": cfg.get("advisories"), "fixture_profile": scope["fixture_profile"]}
        results: list[AdapterResult] = []
        canceled = None
        for adapter in planned:
            canceled = self._cancel_reason(run_id)
            if canceled:
                break
            job = {"adapter": adapter, "staging": snap["staging"], "assets": snap["assets"], "ctx": ctx,
                   "limits": {"cpu_seconds": int(timeout) + 5}}
            if test_behavior and adapter in test_behavior:
                job["test_behavior"] = test_behavior[adapter]
            outcome = None
            # A requeued run (after a coordinator crash) keeps numbering its attempts.
            prior = self.store.one("SELECT COALESCE(MAX(attempt_no), 0) n FROM attempt WHERE run_id=? AND adapter=?",
                                   run_id, adapter)["n"]
            for attempt_no in range(prior + 1, prior + MAX_ATTEMPTS + 1):
                att_id = new_id("att")
                lease = iso(utcnow() + timedelta(seconds=timeout + 30))
                with self.store.transaction() as db:
                    db.execute("""INSERT INTO attempt(id, run_id, adapter, attempt_no, status, lease_token, lease_until,
                                  isolation, started_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                               (att_id, run_id, adapter, attempt_no, "running", new_id("lse"), lease, isolation,
                                iso(utcnow())))
                if isolation == "inline":
                    outcome = run_inline(job)
                else:
                    outcome = run_in_subprocess(job, timeout, lambda: self._cancel_reason(run_id) is not None)
                with self.store.transaction() as db:
                    db.execute("UPDATE attempt SET status=?, finished_at=?, exit_detail=?, lease_token=NULL WHERE id=?",
                               (outcome.status, iso(utcnow()), outcome.detail[:200], att_id))
                if outcome.status not in ("crashed", "bad-output"):
                    break
            if outcome.status == "canceled":
                canceled = self._cancel_reason(run_id) or "canceled by request"
                break
            if outcome.status == "ok":
                data = dict(outcome.result)
                data.pop("isolation", None)
                res = AdapterResult.model_validate(data)
            else:
                from .adapters import ADAPTERS
                res = AdapterResult(adapter=adapter, adapter_version=ADAPTERS[adapter].VERSION, coverage=[
                    Coverage(adapter=adapter, asset="*", state="failed", reason=f"worker-{outcome.status}")])
            if not res.coverage:
                res.coverage.append(Coverage(adapter=adapter, asset="*", state="skipped", reason="no applicable files"))
            results.append(res)
        if canceled:
            with self.store.transaction() as db:
                db.execute("UPDATE run SET status='CANCELED', status_reason=?, finished_at=? WHERE id=?",
                           (canceled, iso(utcnow()), run_id))
                db.execute("UPDATE attempt SET status='canceled', finished_at=? WHERE run_id=? AND status='running'",
                           (iso(utcnow()), run_id))
                self.store.audit("system", "run.cancel", run_id, {"reason": canceled})
            return "CANCELED"
        return self.ws._commit_results(run_id, results)


def reconcile(ws) -> list[str]:
    """Recover runs a dead coordinator left RUNNING (call once, before starting workers)."""
    changed = []
    now = utcnow()
    for run in ws.store.all("SELECT id FROM run WHERE status='RUNNING'"):
        leases = ws.store.all("SELECT lease_until FROM attempt WHERE run_id=? AND status='running'", run["id"])
        if any(parse_ts(r["lease_until"]) and parse_ts(r["lease_until"]) > now for r in leases):
            continue  # someone may still hold it
        claims = ws.store.one("SELECT COUNT(*) n FROM audit_event WHERE action='run.claim' AND entity=?", run["id"])["n"]
        with ws.store.transaction() as db:
            db.execute("UPDATE attempt SET status='abandoned', finished_at=? WHERE run_id=? AND status='running'",
                       (iso(now), run["id"]))
            if claims >= MAX_RUN_CLAIMS:
                db.execute("UPDATE run SET status='FAILED', status_reason='worker lost too many times', finished_at=? "
                           "WHERE id=?", (iso(now), run["id"]))
                ws.store.audit("system", "run.fail", run["id"], {"reason": "abandoned"})
            else:
                db.execute("UPDATE run SET status='QUEUED', started_at=NULL WHERE id=?", (run["id"],))
                ws.store.audit("system", "run.requeue", run["id"], {"reason": "coordinator restarted"})
        changed.append(run["id"])
    return changed


class Coordinator:
    """Background queue consumer for the HTTP API. Owns its own Workspace connection."""

    def __init__(self, home, poll_seconds: float = 0.25):
        self.home = home
        self.poll = poll_seconds
        self._stop = threading.Event()
        self._wake = threading.Event()
        self.thread: threading.Thread | None = None
        self.current: str | None = None

    def start(self) -> None:
        from .workspace import Workspace
        ws = Workspace(self.home)
        reconcile(ws)
        ws.close()
        self.thread = threading.Thread(target=self._loop, name="webaegis-coordinator", daemon=True)
        self.thread.start()

    def notify(self) -> None:
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self.thread:
            self.thread.join(10)

    def _loop(self) -> None:
        from .workspace import Workspace
        ws = Workspace(self.home)
        try:
            while not self._stop.is_set():
                row = ws.store.one("SELECT id FROM run WHERE status='QUEUED' ORDER BY created_at, rowid LIMIT 1")
                if row is None:
                    self._wake.wait(self.poll)
                    self._wake.clear()
                    continue
                self.current = row["id"]
                try:
                    RunExecutor(ws).execute(row["id"])
                except Exception:
                    with ws.store.transaction() as db:
                        db.execute("UPDATE run SET status='FAILED', status_reason='internal error', finished_at=? "
                                   "WHERE id=? AND status IN ('QUEUED','RUNNING')", (iso(utcnow()), row["id"]))
                finally:
                    self.current = None
        finally:
            ws.close()
