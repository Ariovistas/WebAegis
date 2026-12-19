"""The WebAegis application service. The CLI and the HTTP API both call this class, so
they share one set of rules and give the same answers (plan experiment E07).

Main objects, all project-scoped:

* project - a named application under review;
* scope - an administrator's approval of one local directory, with purpose, expiry and an
  optional fixture profile; approving the same root again creates a new revision;
* snapshot - an immutable, hash-verified copy of files under an active scope;
* run - one analysis of a snapshot with a profile; queued, executed by isolated workers;
* finding - a deduplicated issue identified by a versioned fingerprint, with an
  append-only decision history;
* comparison, association, gate result, export - derived, auditable records.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

from . import __version__
from .adapters import ADAPTERS, PROFILES
from .adapters.dependencies import AdvisoryDB
from .auth import Accounts
from .contract import SEVERITY_ORDER, AdapterResult, canonical_json, sha256_text
from .identity import FINGERPRINT_VERSION, asset_of, finding_id, fingerprints, location_label
from .policy import DEFAULT_POLICY, GateInput, GateResult, evaluate, policy_digest, validate_policy
from .review import STATES, ReviewError, check_transition, is_suppressed
from .snapshot import SnapshotError, build_snapshot, remove_staging
from .store import Store, iso, loads, new_id, parse_ts, utcnow

WORKSPACE_DIR = ".webaegis"
RUN_STATES = ("QUEUED", "RUNNING", "COMPLETE", "PARTIAL", "FAILED", "CANCELED")
DEFAULT_CONFIG = {
    "advisories": None,
    "source_roots": [],             # when set, scope roots must sit inside one of these
    "isolation": "subprocess",      # or "inline" (tests and constrained hosts)
    "worker_timeout_seconds": 120,
    "max_queued_runs": 20,
    "session_hours": 12,
    "staging_retention_days": 30,
}
_PROJECT_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
_META_KEYS = ("advisory_id", "aliases", "fixed_versions", "hint", "cookie", "declared_security", "asvs", "owasp",
              "native_rule_id", "operation", "provenance", "fixture_profile", "tool", "advisory_snapshot")


class NotFound(Exception):
    pass


class Conflict(Exception):
    """A request that clashes with current state (HTTP 409)."""


class CapacityError(Exception):
    """The run queue is full (HTTP 429)."""


class Workspace:
    def __init__(self, home: Path):
        self.home = Path(home).resolve()
        if not (self.home / "webaegis.db").exists():
            raise NotFound(f"no WebAegis workspace at {self.home}; run 'webaegis init' first")
        self.config = {**DEFAULT_CONFIG, **json.loads((self.home / "config.json").read_text())}
        self.store = Store(self.home / "webaegis.db")
        self.accounts = Accounts(self.store, session_hours=self.config["session_hours"])

    # --- setup -------------------------------------------------------------------------
    @classmethod
    def init(cls, home: Path, advisories: Path | None = None, **config) -> Workspace:
        home = Path(home)
        home.mkdir(parents=True, exist_ok=True)
        for sub in ("staging", "exports", "blobs"):
            (home / sub).mkdir(exist_ok=True)
        config_path = home / "config.json"
        if not config_path.exists():
            unknown = set(config) - set(DEFAULT_CONFIG)
            if unknown:
                raise ValueError("unknown config keys: " + ", ".join(sorted(unknown)))
            data = {**DEFAULT_CONFIG, **config,
                    "advisories": str(Path(advisories).resolve()) if advisories else None}
            data["source_roots"] = [str(Path(r).resolve()) for r in data["source_roots"]]
            config_path.write_text(json.dumps(data, indent=2) + "\n")
        Store(home / "webaegis.db").close()
        return cls(home)

    def close(self) -> None:
        self.store.close()

    def _save_config(self) -> None:
        (self.home / "config.json").write_text(json.dumps(self.config, indent=2) + "\n")

    def set_advisories(self, path: Path | None) -> None:
        self.config["advisories"] = str(Path(path).resolve()) if path else None
        self._save_config()

    def set_config(self, key: str, value) -> None:
        if key not in DEFAULT_CONFIG:
            raise ValueError(f"unknown setting '{key}'")
        if key == "isolation" and value not in ("subprocess", "inline"):
            raise ValueError("isolation must be 'subprocess' or 'inline'")
        self.config[key] = value
        self._save_config()

    # --- projects ----------------------------------------------------------------------
    def create_project(self, name: str, actor: str = "local", description: str = "") -> str:
        if not _PROJECT_NAME.match(name):
            raise ValueError("project names use lowercase letters, digits, '.', '_' or '-' (2-63 chars)")
        if self.store.one("SELECT 1 FROM project WHERE name=?", name):
            raise Conflict(f"a project named '{name}' already exists")
        pid = new_id("prj")
        with self.store.transaction() as db:
            db.execute("INSERT INTO project VALUES (?,?,?,?,?)", (pid, name, description[:300], actor, iso(utcnow())))
            self.store.audit(actor, "project.create", pid, {"name": name})
        return pid

    def project_id(self, ref: str | None, create_as: str | None = None) -> str:
        ref = ref or "default"
        row = self.store.one("SELECT id FROM project WHERE id=? OR name=?", ref, ref)
        if row:
            return row["id"]
        if create_as is not None:
            return self.create_project(ref, actor=create_as)
        raise NotFound(f"unknown project '{ref}'")

    def get_project(self, ref: str) -> dict:
        pid = self.project_id(ref)
        row = dict(self.store.one("SELECT * FROM project WHERE id=?", pid))
        row["scopes"] = self.list_scopes(pid)
        row["runs"] = self.store.one("SELECT COUNT(*) n FROM run WHERE project_id=?", pid)["n"]
        row["open_findings"] = sum(1 for f in self.project_findings(pid) if f["state"] in ("open", "confirmed"))
        last = self.store.one("SELECT id FROM run WHERE project_id=? AND status IN ('COMPLETE','PARTIAL') "
                              "ORDER BY created_at DESC, rowid DESC LIMIT 1", pid)
        row["latest_run"] = last["id"] if last else None
        return row

    def list_projects(self) -> list[dict]:
        out = []
        for r in self.store.all("SELECT id FROM project ORDER BY created_at, rowid"):
            p = self.get_project(r["id"])
            p.pop("scopes")
            out.append(p)
        return out

    # --- scope (C001) ------------------------------------------------------------------
    def approve_scope(self, root: Path, approved_by: str, purpose: str, days: int = 30, *,
                      project: str | None = None, fixture_profile: str | None = None) -> str:
        root = Path(root).resolve(strict=True)
        if not root.is_dir():
            raise SnapshotError("scope root must be a directory")
        if not purpose.strip():
            raise ValueError("a purpose is required")
        if not 1 <= int(days) <= 365:
            raise ValueError("scope approval lasts between 1 and 365 days")
        allowed = [Path(r) for r in self.config.get("source_roots") or []]
        if allowed and not any(root == a or a in root.parents for a in allowed):
            raise SnapshotError("scope root is outside the configured source roots")
        if fixture_profile is not None and not re.match(r"^[a-z0-9][a-z0-9._-]{0,63}$", fixture_profile):
            raise ValueError("fixture profile must be a short lowercase name")
        pid = self.project_id(project, create_as=approved_by)
        now = utcnow()
        scope_id = new_id("scp")
        expires = now + timedelta(days=int(days))
        revision = self.store.one("SELECT COALESCE(MAX(revision), 0) + 1 r FROM scope WHERE project_id=?", pid)["r"]
        digest = sha256_text(canonical_json([pid, revision, str(root), approved_by, purpose, iso(expires),
                                             fixture_profile]))
        with self.store.transaction() as db:
            for old in db.execute("SELECT id FROM scope WHERE project_id=? AND root=? AND revoked_at IS NULL",
                                  (pid, str(root))).fetchall():
                db.execute("UPDATE scope SET revoked_at=?, revoked_by=? WHERE id=?",
                           (iso(now), f"superseded by {scope_id}", old["id"]))
            db.execute("""INSERT INTO scope(id, root, approved_by, purpose, expires_at, revoked_at, digest, created_at,
                          project_id, revision, fixture_profile) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                       (scope_id, str(root), approved_by, purpose.strip()[:300], iso(expires), None, digest, iso(now),
                        pid, revision, fixture_profile))
            self.store.audit(approved_by, "scope.approve", scope_id,
                             {"project": pid, "revision": revision, "root_name": root.name, "purpose": purpose,
                              "fixture_profile": fixture_profile})
        return scope_id

    def revoke_scope(self, scope_id: str, actor: str) -> list[str]:
        """Revoke a scope. Queued runs that depend on it are canceled now; running ones stop
        at the next check and end CANCELED. Returns the affected run ids."""
        with self.store.transaction() as db:
            if not db.execute("UPDATE scope SET revoked_at=?, revoked_by=? WHERE id=? AND revoked_at IS NULL",
                              (iso(utcnow()), actor, scope_id)).rowcount:
                raise NotFound("no active scope with that id")
            affected = [r["id"] for r in db.execute(
                """SELECT r.id FROM run r JOIN snapshot s ON s.id=r.snapshot_id
                   WHERE s.scope_id=? AND r.status IN ('QUEUED','RUNNING')""", (scope_id,)).fetchall()]
            db.execute("""UPDATE run SET status='CANCELED', status_reason='scope revoked', finished_at=?
                          WHERE status='QUEUED' AND snapshot_id IN (SELECT id FROM snapshot WHERE scope_id=?)""",
                       (iso(utcnow()), scope_id))
            db.execute("""UPDATE run SET cancel_requested=1 WHERE status='RUNNING'
                          AND snapshot_id IN (SELECT id FROM snapshot WHERE scope_id=?)""", (scope_id,))
            self.store.audit(actor, "scope.revoke", scope_id, {"runs_canceled": affected})
        return affected

    def list_scopes(self, project: str | None = None) -> list[dict]:
        now = utcnow()
        rows = self.store.all("SELECT * FROM scope ORDER BY created_at, rowid") if project is None else \
            self.store.all("SELECT * FROM scope WHERE project_id=? ORDER BY created_at, rowid", self.project_id(project))
        out = []
        for r in rows:
            d = dict(r)
            d["root_name"] = Path(d["root"]).name
            d["active"] = not d["revoked_at"] and parse_ts(d["expires_at"]) > now
            out.append(d)
        return out

    def _active_scope_for(self, root: Path, project_id: str | None = None):
        now = utcnow()
        rows = self.store.all("SELECT * FROM scope WHERE revoked_at IS NULL ORDER BY created_at DESC, rowid DESC")
        for row in rows:
            if project_id and row["project_id"] != project_id:
                continue
            scope_root = Path(row["root"])
            if parse_ts(row["expires_at"]) <= now:
                continue
            if root == scope_root or scope_root in root.parents:
                return row
        return None

    # --- snapshots (C002) ----------------------------------------------------------------
    def snapshot(self, root: Path, actor: str = "local", label: str | None = None, project: str | None = None) -> str:
        root = Path(root).resolve(strict=True)
        pid = self.project_id(project) if project else None
        scope = self._active_scope_for(root, pid)
        if scope is None:
            raise SnapshotError("no approved, unexpired scope covers this directory; run 'webaegis scope approve' first")
        snap_id = new_id("snp")
        staging = self.home / "staging" / snap_id
        try:
            manifest = build_snapshot(root, staging)
        except Exception:
            remove_staging(staging)
            raise
        with self.store.transaction() as db:
            db.execute("""INSERT INTO snapshot(id, scope_id, label, manifest_digest, manifest_json, staging, created_at,
                          project_id) VALUES (?,?,?,?,?,?,?,?)""",
                       (snap_id, scope["id"], (label or root.name)[:120], manifest.digest,
                        canonical_json(manifest.to_dict()), str(staging), iso(utcnow()), scope["project_id"]))
            self.store.audit(actor, "snapshot.create", snap_id,
                             {"manifest": manifest.digest, "files": len(manifest.assets), "scope": scope["id"],
                              "excluded": len(manifest.exclusions)})
        return snap_id

    def get_snapshot(self, snap_id: str) -> dict:
        row = self.store.one("SELECT * FROM snapshot WHERE id=?", snap_id)
        if not row:
            raise NotFound(f"unknown snapshot {snap_id}")
        manifest = loads(row["manifest_json"])
        return {"id": row["id"], "label": row["label"], "manifest_digest": row["manifest_digest"],
                "created_at": row["created_at"], "files": len(manifest["assets"]),
                "excluded": manifest["exclusions"], "assets": manifest["assets"], "staging": row["staging"],
                "scope_id": row["scope_id"], "project_id": row["project_id"],
                "source_purged_at": row["source_purged_at"]}

    def list_snapshots(self, project: str | None = None) -> list[dict]:
        sql = "SELECT id, label, manifest_digest, created_at, project_id, scope_id, source_purged_at FROM snapshot"
        if project:
            return [dict(r) for r in self.store.all(sql + " WHERE project_id=? ORDER BY created_at, rowid",
                                                    self.project_id(project))]
        return [dict(r) for r in self.store.all(sql + " ORDER BY created_at, rowid")]

    # --- runs (C003-C010) ----------------------------------------------------------------
    def queue_run(self, snap_id: str, profile: str = "default", actor: str = "local") -> str:
        if profile not in PROFILES:
            raise ValueError(f"unknown profile '{profile}' (choose from {', '.join(PROFILES)})")
        snap = self.get_snapshot(snap_id)
        if snap["source_purged_at"]:
            raise SnapshotError("this snapshot's staged files were purged by retention; take a new snapshot")
        scope = self.store.one("SELECT * FROM scope WHERE id=?", snap["scope_id"])
        if scope["revoked_at"] or parse_ts(scope["expires_at"]) <= utcnow():
            raise SnapshotError("the scope for this snapshot was revoked or has expired")
        queued = self.store.one("SELECT COUNT(*) n FROM run WHERE status IN ('QUEUED','RUNNING')")["n"]
        if queued >= int(self.config["max_queued_runs"]):
            raise CapacityError(f"{queued} runs are already waiting; try again when the queue drains")
        planned = PROFILES[profile]
        run_id = new_id("run")
        versions = {name: ADAPTERS[name].VERSION for name in planned}
        with self.store.transaction() as db:  # persist intent before doing work
            db.execute("""INSERT INTO run(id, snapshot_id, profile, adapters_json, status, advisory_digest, created_at,
                          finished_at, project_id, actor) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                       (run_id, snap_id, profile, canonical_json(versions), "QUEUED", None, iso(utcnow()), None,
                        snap["project_id"], actor))
            self.store.audit(actor, "run.queue", run_id, {"snapshot": snap_id, "profile": profile})
        return run_id

    def execute_run(self, run_id: str, test_behavior: dict | None = None) -> str:
        from .jobs import RunExecutor
        return RunExecutor(self).execute(run_id, test_behavior=test_behavior)

    def analyze(self, snap_id: str, profile: str = "default", actor: str = "local",
                test_behavior: dict | None = None) -> str:
        """Queue a run and execute it now (the CLI path). The API queues instead."""
        run_id = self.queue_run(snap_id, profile, actor)
        self.execute_run(run_id, test_behavior=test_behavior)
        return run_id

    def cancel_run(self, run_id: str, actor: str) -> str:
        run = self.get_run(run_id)
        with self.store.transaction() as db:
            if run["status"] == "QUEUED":
                db.execute("UPDATE run SET status='CANCELED', status_reason='canceled by request', finished_at=? "
                           "WHERE id=? AND status='QUEUED'", (iso(utcnow()), run_id))
                new = "CANCELED"
            elif run["status"] == "RUNNING":
                db.execute("UPDATE run SET cancel_requested=1 WHERE id=?", (run_id,))
                new = "CANCELING"
            else:
                raise Conflict(f"run is already {run['status']}")
            self.store.audit(actor, "run.cancel_request", run_id, {"was": run["status"]})
        return new

    def _commit_results(self, run_id: str, results: list[AdapterResult]) -> str:
        run = self.store.one("SELECT * FROM run WHERE id=?", run_id)
        pid = run["project_id"]
        statuses = {r.status for r in results}
        status = "COMPLETE" if statuses <= {"COMPLETE"} else "FAILED" if statuses == {"FAILED"} else "PARTIAL"
        advisory_digest = next((r.data_digest for r in results if r.data_digest), None)
        reopened = []
        with self.store.transaction() as db:  # evidence, coverage and findings commit atomically
            for res in results:
                for cov in res.coverage:
                    db.execute("INSERT OR REPLACE INTO coverage VALUES (?,?,?,?,?)",
                               (run_id, cov.adapter, cov.asset, cov.state, cov.reason))
                for ev, fp in zip(res.evidence, fingerprints(res.evidence), strict=False):
                    ev_digest = ev.digest()
                    ev_id = "evd_" + ev_digest.split(":", 1)[1][:16] + "_" + run_id[-6:]
                    db.execute("INSERT OR IGNORE INTO evidence VALUES (?,?,?,?,?,?)",
                               (ev_id, run_id, ev.adapter, ev.rule_id, ev_digest, canonical_json(ev.model_dump())))
                    db.execute(
                        """INSERT INTO finding(id, project_id, fingerprint, fingerprint_version, adapter, rule_id, title,
                             severity, confidence, locator_json, first_seen_run, last_seen_run)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                           ON CONFLICT(project_id, fingerprint) DO UPDATE SET last_seen_run=excluded.last_seen_run,
                             severity=excluded.severity, confidence=excluded.confidence, title=excluded.title,
                             locator_json=excluded.locator_json""",
                        (finding_id(fp, pid), pid, fp, FINGERPRINT_VERSION, ev.adapter, ev.rule_id, ev.title,
                         ev.severity, ev.confidence, canonical_json(ev.locator.model_dump()), run_id, run_id))
                    fid = db.execute("SELECT id FROM finding WHERE project_id=? AND fingerprint=?", (pid, fp)
                                     ).fetchone()["id"]
                    db.execute("INSERT OR IGNORE INTO occurrence VALUES (?,?,?)", (fid, ev_id, run_id))
                    last = db.execute("SELECT state, revision FROM decision WHERE finding_id=? "
                                      "ORDER BY revision DESC LIMIT 1", (fid,)).fetchone()
                    if last and last["state"] == "verified_resolved" and fid not in reopened:
                        # regression: a verified fix came back. Reopen it; never silently stay resolved.
                        db.execute("INSERT INTO decision VALUES (?,?,?,?,?,?,?,?,?,?)",
                                   (new_id("dec"), fid, last["revision"] + 1, "open", "system", "system",
                                    f"regression: observed again in {run_id}", None, None, iso(utcnow())))
                        reopened.append(fid)
            db.execute("UPDATE run SET status=?, advisory_digest=?, finished_at=? WHERE id=?",
                       (status, advisory_digest, iso(utcnow()), run_id))
            self.store.audit("system", "run.finish", run_id, {"status": status, "regressions": reopened})
        return status

    def get_run(self, run_id: str) -> dict:
        row = self.store.one("SELECT * FROM run WHERE id=?", run_id)
        if not row:
            raise NotFound(f"unknown run {run_id}")
        snap = self.store.one("SELECT label, manifest_digest FROM snapshot WHERE id=?", row["snapshot_id"])
        counts = {r["severity"]: r["n"] for r in self.store.all(
            """SELECT f.severity, COUNT(DISTINCT f.id) n FROM occurrence o JOIN finding f ON f.id=o.finding_id
               WHERE o.run_id=? GROUP BY f.severity""", run_id)}
        return {"id": row["id"], "project_id": row["project_id"], "snapshot_id": row["snapshot_id"],
                "snapshot_label": snap["label"], "manifest_digest": snap["manifest_digest"],
                "profile": row["profile"], "adapters": loads(row["adapters_json"]), "status": row["status"],
                "status_reason": row["status_reason"], "cancel_requested": bool(row["cancel_requested"]),
                "actor": row["actor"], "advisory_digest": row["advisory_digest"], "created_at": row["created_at"],
                "started_at": row["started_at"], "finished_at": row["finished_at"],
                "findings_by_severity": counts}

    def run_progress(self, run_id: str) -> list[dict]:
        run = self.get_run(run_id)
        attempts = self.store.all("SELECT adapter, attempt_no, status, isolation, exit_detail, started_at, finished_at "
                                  "FROM attempt WHERE run_id=? ORDER BY started_at, rowid", run_id)
        by = {}
        for a in attempts:
            by[a["adapter"]] = dict(a)
        return [{"adapter": name, **(by.get(name) or {"status": "waiting", "attempt_no": 0})}
                for name in run["adapters"]]

    def list_runs(self, project: str | None = None, limit: int = 200) -> list[dict]:
        if project:
            ids = self.store.all("SELECT id FROM run WHERE project_id=? ORDER BY created_at, rowid LIMIT ?",
                                 self.project_id(project), limit)
        else:
            ids = self.store.all("SELECT id FROM run ORDER BY created_at, rowid LIMIT ?", limit)
        return [self.get_run(r["id"]) for r in ids]

    def coverage(self, run_id: str) -> list[dict]:
        self.get_run(run_id)
        return [dict(r) for r in self.store.all(
            "SELECT adapter, asset, state, reason FROM coverage WHERE run_id=? ORDER BY adapter, asset", run_id)]

    def coverage_summary(self, run_id: str) -> list[dict]:
        rows = self.coverage(run_id)
        run = self.get_run(run_id)
        out = []
        for adapter in run["adapters"]:
            mine = [r for r in rows if r["adapter"] == adapter]
            states = [r["state"] for r in mine]
            if not mine:
                overall = "not-run"
            elif all(s == "skipped" for s in states):
                overall = "skipped"
            elif any(s in ("failed", "unavailable", "partial") for s in states):
                overall = "partial" if any(s == "scanned" for s in states) else (
                    "unavailable" if "unavailable" in states else "failed" if "failed" in states else "partial")
            else:
                overall = "complete"
            out.append({"adapter": adapter, "state": overall,
                        "assets": sum(1 for s in states if s != "skipped"),
                        "notes": sorted({r["reason"] for r in mine if r["state"] != "scanned" and r["reason"]})})
        return out

    # --- findings and review (C011-C012) -------------------------------------------------
    def _latest_decision(self, fid: str):
        return self.store.one("SELECT * FROM decision WHERE finding_id=? ORDER BY revision DESC LIMIT 1", fid)

    def _finding_row_to_dict(self, row, at: datetime, evidence: dict | None = None) -> dict:
        dec = self._latest_decision(row["id"])
        state = dec["state"] if dec else "open"
        expires = parse_ts(dec["expires_at"]) if dec else None
        locator = loads(row["locator_json"])
        out = {"id": row["id"], "project_id": row["project_id"], "fingerprint": row["fingerprint"],
               "adapter": row["adapter"], "rule_id": row["rule_id"], "title": row["title"],
               "severity": row["severity"], "confidence": row["confidence"], "locator": locator,
               "location": location_label(locator), "state": state, "revision": dec["revision"] if dec else 0,
               "exception_expires_at": dec["expires_at"] if dec and dec["expires_at"] else None,
               "suppressed": is_suppressed(state, expires, at), "first_seen_run": row["first_seen_run"],
               "last_seen_run": row["last_seen_run"]}
        if evidence is not None:
            out["message"] = evidence["message"]
            out["cwe"] = evidence.get("cwe")
            out["remediation"] = evidence.get("meta", {}).get("remediation")
            out["evidence_digest"] = evidence.get("_digest")
            out["meta"] = {k: v for k, v in evidence.get("meta", {}).items() if k in _META_KEYS}
        return out

    def findings(self, run_id: str, at: datetime | None = None, *, severity: str | None = None,
                 state: str | None = None, adapter: str | None = None, rule: str | None = None,
                 q: str | None = None) -> list[dict]:
        self.get_run(run_id)
        at = at or utcnow()
        rows = self.store.all(
            """SELECT f.*, e.json AS ev_json, e.digest AS ev_digest FROM occurrence o
               JOIN finding f ON f.id=o.finding_id JOIN evidence e ON e.id=o.evidence_id
               WHERE o.run_id=?""", run_id)
        out = []
        for row in rows:
            ev = loads(row["ev_json"])
            ev["_digest"] = row["ev_digest"]
            out.append(self._finding_row_to_dict(row, at, ev))
        if severity:
            floor = SEVERITY_ORDER.get(severity, 0)
            out = [f for f in out if SEVERITY_ORDER[f["severity"]] >= floor]
        if state:
            out = [f for f in out if f["state"] == state]
        if adapter:
            out = [f for f in out if f["adapter"] == adapter]
        if rule:
            out = [f for f in out if f["rule_id"] == rule]
        if q:
            needle = q.lower()
            out = [f for f in out if needle in f["title"].lower() or needle in f["location"].lower()
                   or needle in f["rule_id"].lower()]
        out.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["adapter"], f["location"], f["rule_id"]))
        return out

    def project_findings(self, project: str) -> list[dict]:
        pid = self.project_id(project)
        at = utcnow()
        return [self._finding_row_to_dict(r, at) for r in
                self.store.all("SELECT * FROM finding WHERE project_id=? ORDER BY rowid", pid)]

    def get_finding(self, fid: str) -> dict:
        row = self.store.one("SELECT * FROM finding WHERE id=?", fid)
        if not row:
            raise NotFound(f"unknown finding {fid}")
        latest = self.store.one(
            """SELECT e.json, e.digest FROM occurrence o JOIN evidence e ON e.id=o.evidence_id
               JOIN run r ON r.id=o.run_id WHERE o.finding_id=? ORDER BY r.created_at DESC, r.rowid DESC LIMIT 1""", fid)
        ev = None
        if latest:
            ev = loads(latest["json"])
            ev["_digest"] = latest["digest"]
        out = self._finding_row_to_dict(row, utcnow(), ev)
        out["history"] = [dict(r) for r in self.store.all(
            "SELECT revision, state, actor, role, reason, expires_at, comparison_id, created_at FROM decision "
            "WHERE finding_id=? ORDER BY revision", fid)]
        out["seen_in_runs"] = [r["run_id"] for r in self.store.all(
            "SELECT DISTINCT o.run_id FROM occurrence o JOIN run r ON r.id=o.run_id WHERE o.finding_id=? "
            "ORDER BY r.created_at", fid)]
        out["associations"] = [dict(r) for r in self.store.all(
            "SELECT id, comparison_id, baseline_finding, candidate_finding, kind, confidence, state, decided_by "
            "FROM association WHERE baseline_finding=? OR candidate_finding=?", fid, fid)]
        return out

    def decide(self, fid: str, state: str, *, actor: str, role: str, reason: str,
               expires_at: str | None = None, expected_revision: int | None = None,
               comparison_id: str | None = None) -> dict:
        current = self.get_finding(fid)
        now = utcnow()
        try:
            expires = parse_ts(expires_at) if expires_at else None
        except ValueError as exc:
            raise ReviewError("invalid", "expiry must be an ISO 8601 time, e.g. 2027-03-01T00:00:00Z") from exc
        if expires_at and not re.search(r"(Z|[+-]\d\d:?\d\d)$", expires_at.strip()):
            raise ReviewError("invalid", "expiry must include a time zone, e.g. 2027-03-01T00:00:00Z")
        resolved = False
        if state == "verified_resolved" and comparison_id:
            comp = self.store.one("SELECT result_json, compatible FROM comparison WHERE id=?", comparison_id)
            resolved = bool(comp and comp["compatible"] and fid in loads(comp["result_json"])["candidate_resolved"])
        check_transition(current["state"], current["revision"], state, role=role, reason=reason,
                         expires_at=expires, expected_revision=current["revision"] if expected_revision is None
                         else expected_revision, now=now, resolved_by_comparison=resolved)
        with self.store.transaction() as db:
            try:
                db.execute("INSERT INTO decision VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (new_id("dec"), fid, current["revision"] + 1, state, actor, role, reason.strip()[:500],
                            iso(expires) if expires else None, comparison_id, iso(now)))
            except Exception as exc:  # two reviewers raced for the same revision
                raise ReviewError("stale", "someone else changed this finding; reload and retry") from exc
            self.store.audit(actor, "finding.decide", fid,
                             {"state": state, "revision": current["revision"] + 1, "expires_at": iso(expires)})
        return self.get_finding(fid)

    def exceptions(self, project: str | None = None, at: datetime | None = None) -> list[dict]:
        """Every finding currently held as false_positive or accepted_risk, soonest expiry first."""
        at = at or utcnow()
        sql = "SELECT * FROM finding" + (" WHERE project_id=?" if project else "")
        rows = self.store.all(sql, self.project_id(project)) if project else self.store.all(sql)
        out = []
        for r in rows:
            f = self._finding_row_to_dict(r, at)
            if f["state"] in ("false_positive", "accepted_risk"):
                exp = parse_ts(f["exception_expires_at"])
                f["expired"] = not exp or exp <= at
                f["days_left"] = round((exp - at).total_seconds() / 86400, 1) if exp else None
                out.append(f)
        out.sort(key=lambda f: f["exception_expires_at"] or "")
        return out

    # --- comparison and associations (C013) --------------------------------------------
    def compare(self, baseline: str, candidate: str, actor: str = "local") -> dict:
        b, c = self.get_run(baseline), self.get_run(candidate)
        problems = []
        if b["project_id"] != c["project_id"]:
            problems.append("runs belong to different projects")
        if b["profile"] != c["profile"]:
            problems.append("profiles differ")
        if b["adapters"] != c["adapters"]:
            problems.append("check versions differ")
        if b["advisory_digest"] != c["advisory_digest"]:
            problems.append("advisory snapshots differ")
        for run in (b, c):
            if run["status"] not in ("COMPLETE", "PARTIAL"):
                problems.append(f"run {run['id']} is {run['status']}")
        compatible = not problems
        base = {f["id"]: f for f in self.findings(baseline)}
        cand = {f["id"]: f for f in self.findings(candidate)}
        cand_cov = {(r["adapter"], r["asset"]): r["state"] for r in self.coverage(candidate)}
        result = {"new": sorted(set(cand) - set(base)), "persistent": sorted(set(base) & set(cand)),
                  "candidate_resolved": [], "indeterminate": []}
        reasons: dict[str, str] = {}
        assoc: list[tuple[str, str, str, str]] = []
        new_by_rule: dict[tuple, list[str]] = {}
        for fid in result["new"]:
            f = cand[fid]
            new_by_rule.setdefault((f["adapter"], f["rule_id"]), []).append(fid)
        for fid in sorted(set(base) - set(cand)):
            f = base[fid]
            state = cand_cov.get((f["adapter"], asset_of(f["locator"])))
            twins = new_by_rule.get((f["adapter"], f["rule_id"]), [])
            moved = [t for t in twins if _looks_moved(f, cand[t])]
            if not compatible:
                result["indeterminate"].append(fid)
                reasons[fid] = "runs are not comparable: " + ", ".join(problems)
            elif moved:
                # the same rule fired on a renamed file or a rewritten line: do not call it fixed
                result["indeterminate"].append(fid)
                kind = "rename" if asset_of(cand[moved[0]]["locator"]) != asset_of(f["locator"]) else "line-change"
                reasons[fid] = f"possibly the same issue as {moved[0]} ({kind}); a reviewer should confirm"
                for t in moved[:3]:
                    assoc.append((fid, t, kind, "medium" if len(moved) == 1 else "low"))
            elif state == "scanned":
                result["candidate_resolved"].append(fid)
            else:
                result["indeterminate"].append(fid)
                reasons[fid] = "the file was not fully checked in the candidate run" if state else \
                    "the file is missing from the candidate snapshot"
        comp_id = new_id("cmp")
        with self.store.transaction() as db:
            db.execute("""INSERT INTO comparison(id, baseline_run, candidate_run, compatible, result_json, created_at,
                          project_id, problems_json, created_by) VALUES (?,?,?,?,?,?,?,?,?)""",
                       (comp_id, baseline, candidate, int(compatible), canonical_json(result), iso(utcnow()),
                        c["project_id"], canonical_json(problems), actor))
            for bf, cf, kind, conf in assoc:
                db.execute("INSERT INTO association VALUES (?,?,?,?,?,?,?,?,?)",
                           (new_id("asc"), comp_id, bf, cf, kind, conf, "proposed", None, None))
            self.store.audit(actor, "comparison.create", comp_id,
                             {"baseline": baseline, "candidate": candidate, "compatible": compatible})
        return self.get_comparison(comp_id, base=base, cand=cand, reasons=reasons)

    def get_comparison(self, comp_id: str, *, base=None, cand=None, reasons=None) -> dict:
        row = self.store.one("SELECT * FROM comparison WHERE id=?", comp_id)
        if not row:
            raise NotFound(f"unknown comparison {comp_id}")
        result = loads(row["result_json"])
        base = base or {f["id"]: f for f in self.findings(row["baseline_run"])}
        cand = cand or {f["id"]: f for f in self.findings(row["candidate_run"])}
        associations = [dict(r) for r in self.store.all(
            "SELECT id, baseline_finding, candidate_finding, kind, confidence, state, decided_by, decided_at "
            "FROM association WHERE comparison_id=? ORDER BY rowid", comp_id)]
        if reasons is None:
            reasons = {a["baseline_finding"]: f"possibly the same issue as {a['candidate_finding']} ({a['kind']})"
                       for a in associations}
        return {"id": comp_id, "baseline": row["baseline_run"], "candidate": row["candidate_run"],
                "compatible": bool(row["compatible"]), "problems": loads(row["problems_json"]) or [],
                **result, "indeterminate_reasons": reasons, "associations": associations,
                "details": {fid: {k: (base.get(fid) or cand.get(fid))[k] for k in ("rule_id", "severity", "location")}
                            for fid in set(base) | set(cand)}}

    def decide_association(self, assoc_id: str, accept: bool, *, actor: str, role: str) -> dict:
        if role != "reviewer":
            raise ReviewError("denied", "only a reviewer can accept or reject an association")
        row = self.store.one("SELECT * FROM association WHERE id=?", assoc_id)
        if not row:
            raise NotFound(f"unknown association {assoc_id}")
        if row["state"] != "proposed":
            raise ReviewError("invalid", f"association is already {row['state']}")
        state = "accepted" if accept else "rejected"
        with self.store.transaction() as db:
            db.execute("UPDATE association SET state=?, decided_by=?, decided_at=? WHERE id=?",
                       (state, actor, iso(utcnow()), assoc_id))
            self.store.audit(actor, "association.decide", assoc_id, {"state": state})
        return dict(self.store.one("SELECT * FROM association WHERE id=?", assoc_id))

    # --- policy and gate (C014) ----------------------------------------------------------
    def save_policy(self, policy: dict, actor: str) -> str:
        policy = validate_policy(policy)
        digest = policy_digest(policy)
        existing = self.store.one("SELECT id FROM policy_revision WHERE digest=?", digest)
        with self.store.transaction() as db:
            if existing:
                rev = existing["id"]
                db.execute("UPDATE policy_revision SET created_at=?, created_by=? WHERE id=?",
                           (iso(utcnow()), actor, rev))
            else:
                rev = new_id("pol")
                db.execute("INSERT INTO policy_revision VALUES (?,?,?,?,?)",
                           (rev, digest, canonical_json(policy), actor, iso(utcnow())))
            self.store.audit(actor, "policy.update", rev, {"digest": digest})
        return rev

    def current_policy(self) -> tuple[str | None, dict]:
        row = self.store.one("SELECT * FROM policy_revision ORDER BY created_at DESC, rowid DESC LIMIT 1")
        return (row["id"], loads(row["config_json"])) if row else (None, validate_policy(DEFAULT_POLICY))

    def policy_revisions(self) -> list[dict]:
        return [{**dict(r), "config": loads(r["config_json"])} for r in self.store.all(
            "SELECT id, digest, config_json, created_by, created_at FROM policy_revision ORDER BY created_at DESC")]

    def _advisory_age(self, at: datetime) -> float | None:
        adv = self.config.get("advisories")
        if adv and Path(adv).exists():
            try:
                return AdvisoryDB.load(Path(adv)).age_days(at)
            except Exception:
                return None
        return None

    def gate(self, run_id: str, policy: dict | None = None, at: datetime | None = None, actor: str = "local",
             baseline_run: str | None = None) -> GateResult:
        if policy is None:
            rev_id, policy = self.current_policy()
        else:
            rev_id = None
        policy = validate_policy(policy)
        run = self.get_run(run_id)
        at = at or utcnow()
        baseline_fps = None
        extra = []
        if baseline_run:
            b = self.get_run(baseline_run)
            if b["project_id"] != run["project_id"] or b["status"] not in ("COMPLETE", "PARTIAL"):
                extra.append({"verdict": "INCOMPLETE", "code": "baseline-unusable",
                              "detail": "baseline run is from another project or did not finish"})
            else:
                baseline_fps = {f["fingerprint"] for f in self.findings(baseline_run, at)}
        gi = GateInput(run_status=run["status"], planned_adapters=list(run["adapters"]),
                       coverage=self.coverage(run_id), findings=self.findings(run_id, at),
                       advisory_age_days=self._advisory_age(at), evaluated_at=at,
                       baseline_fingerprints=baseline_fps)
        result = evaluate(policy, gi)
        if extra and result.verdict in ("PASS", "FAIL"):
            result = GateResult("INCOMPLETE", extra + result.reasons)
        elif extra:
            result.reasons[:0] = extra
        with self.store.transaction() as db:
            db.execute("""INSERT INTO gate_result(id, run_id, policy_digest, verdict, reasons_json, evaluated_at,
                          policy_revision_id, baseline_run, explanation_digest) VALUES (?,?,?,?,?,?,?,?,?)""",
                       (new_id("gat"), run_id, policy_digest(policy), result.verdict, canonical_json(result.reasons),
                        iso(at), rev_id, baseline_run, sha256_text(canonical_json(result.reasons))))
            self.store.audit(actor, "gate.evaluate", run_id, {"verdict": result.verdict, "baseline": baseline_run})
        return result

    def gate_history(self, run_id: str) -> list[dict]:
        return [{**dict(r), "reasons": loads(r["reasons_json"])} for r in self.store.all(
            "SELECT id, verdict, policy_digest, policy_revision_id, baseline_run, reasons_json, evaluated_at "
            "FROM gate_result WHERE run_id=? ORDER BY evaluated_at DESC, rowid DESC", run_id)]

    # --- exports (C015) ------------------------------------------------------------------
    def report_bundle(self, run_id: str, policy: dict | None = None, actor: str = "local") -> dict:
        run = self.get_run(run_id)
        if policy is None:
            _, policy = self.current_policy()
        gate = self.gate(run_id, policy, actor=actor)
        project = self.store.one("SELECT name FROM project WHERE id=?", run["project_id"])
        return {"tool": {"name": "WebAegis", "version": __version__}, "project": project["name"] if project else None,
                "run": run, "coverage": self.coverage(run_id), "coverage_summary": self.coverage_summary(run_id),
                "findings": self.findings(run_id), "audit_head": self.store.audit_head(),
                "gate": {"verdict": gate.verdict, "policy_digest": policy_digest(policy), "reasons": gate.reasons}}

    def export(self, run_id: str, fmt: str, out: Path | None = None, policy: dict | None = None,
               actor: str = "local") -> Path:
        """Render a report, store it in the content-addressed blob store, record it, and
        (when ``out`` is given) also write a copy there. Returns the written path."""
        from .export import FORMATS, atomic_write_bytes, render
        if fmt not in FORMATS:
            raise ValueError(f"unknown export format '{fmt}' (choose from {', '.join(FORMATS)})")
        bundle = self.report_bundle(run_id, policy, actor)
        data, filename, manifest = render(bundle, fmt)
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        blob = self.blob_path(digest)
        if not blob.exists():
            atomic_write_bytes(blob, data)
        exp_id = new_id("exp")
        with self.store.transaction() as db:
            db.execute("INSERT INTO export VALUES (?,?,?,?,?,?,?,?,?)",
                       (exp_id, run_id, fmt, digest, len(data), filename, canonical_json(manifest), actor,
                        iso(utcnow())))
            self.store.audit(actor, "export.create", run_id, {"format": fmt, "export": exp_id, "digest": digest})
        target = Path(out) if out else self.home / "exports" / f"{run_id}-{filename}"
        return atomic_write_bytes(target, data)

    def blob_path(self, digest: str) -> Path:
        hexd = digest.split(":", 1)[1]
        if not re.fullmatch(r"[0-9a-f]{64}", hexd):
            raise ValueError("bad digest")
        return self.home / "blobs" / hexd[:2] / hexd

    def list_exports(self, run_id: str | None = None) -> list[dict]:
        sql = "SELECT id, run_id, format, blob_digest, size, filename, created_by, created_at FROM export"
        rows = self.store.all(sql + " WHERE run_id=? ORDER BY created_at DESC, rowid DESC", run_id) if run_id else \
            self.store.all(sql + " ORDER BY created_at DESC, rowid DESC")
        return [dict(r) for r in rows]

    def read_export(self, export_id: str) -> tuple[bytes, dict]:
        row = self.store.one("SELECT * FROM export WHERE id=?", export_id)
        if not row:
            raise NotFound(f"unknown export {export_id}")
        data = self.blob_path(row["blob_digest"]).read_bytes()
        if "sha256:" + hashlib.sha256(data).hexdigest() != row["blob_digest"]:
            raise Conflict("stored export does not match its digest")
        return data, dict(row)

    # --- audit (C018) --------------------------------------------------------------------
    def audit_events(self, limit: int = 100, before: int | None = None, entity: str | None = None) -> list[dict]:
        sql = "SELECT seq, actor, action, entity, detail_json, ts, hash FROM audit_event WHERE 1=1"
        args: list = []
        if before:
            sql += " AND seq < ?"
            args.append(int(before))
        if entity:
            sql += " AND entity = ?"
            args.append(entity)
        sql += " ORDER BY seq DESC LIMIT ?"
        args.append(max(1, min(int(limit), 500)))
        return [{**dict(r), "detail": loads(r["detail_json"])} for r in self.store.all(sql, *args)]

    def stats(self) -> dict:
        one = self.store.one
        return {
            "projects": one("SELECT COUNT(*) n FROM project")["n"],
            "active_scopes": sum(1 for s in self.list_scopes() if s["active"]),
            "runs": {r["status"]: r["n"] for r in self.store.all("SELECT status, COUNT(*) n FROM run GROUP BY status")},
            "findings": one("SELECT COUNT(*) n FROM finding")["n"],
            "exceptions": len(self.exceptions()),
            "audit_events": one("SELECT COUNT(*) n FROM audit_event")["n"],
            "schema_version": self.store.schema_version,
            "isolation": self.config.get("isolation"),
        }


def _looks_moved(old: dict, new: dict) -> bool:
    """Candidate association between a vanished baseline finding and a new one."""
    if old["adapter"] != new["adapter"] or old["rule_id"] != new["rule_id"]:
        return False
    a, b = old["locator"], new["locator"]
    if a["kind"] != b["kind"]:
        return False
    if a["kind"] == "source":
        same_file = a["path"] == b["path"]
        same_name = a["path"].rsplit("/", 1)[-1] == b["path"].rsplit("/", 1)[-1]
        return same_file or same_name
    if a["kind"] == "dependency":
        return a["name"] == b["name"] and a["ecosystem"] == b["ecosystem"]
    if a["kind"] == "spec":
        return a["pointer"] == b["pointer"]
    return a.get("exchange") == b.get("exchange") and a.get("header") == b.get("header")


__all__ = ["Workspace", "NotFound", "Conflict", "CapacityError", "ReviewError", "SnapshotError", "STATES",
           "RUN_STATES", "WORKSPACE_DIR", "DEFAULT_CONFIG"]
