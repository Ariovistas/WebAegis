"""SQLite persistence (WAL), schema migrations and the hash-chained audit log (C010, C018).

The schema is migration-managed. ``SCHEMA_VERSION`` is the version this code writes;
opening an older database upgrades it inside one transaction, and opening a newer one
is refused (it was written by a newer WebAegis). Migration ``1`` is the 0.1 beta schema,
kept verbatim so that beta workspaces upgrade cleanly and the upgrade path is tested.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from .contract import canonical_json

SCHEMA_VERSION = 2

# --- migration 1: the 0.1.0b1 beta schema (unchanged) ----------------------------------------
V1 = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scope(
  id TEXT PRIMARY KEY, root TEXT NOT NULL, approved_by TEXT NOT NULL, purpose TEXT NOT NULL,
  expires_at TEXT, revoked_at TEXT, digest TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS snapshot(
  id TEXT PRIMARY KEY, scope_id TEXT NOT NULL REFERENCES scope(id), label TEXT NOT NULL,
  manifest_digest TEXT NOT NULL, manifest_json TEXT NOT NULL, staging TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS run(
  id TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL REFERENCES snapshot(id), profile TEXT NOT NULL,
  adapters_json TEXT NOT NULL, status TEXT NOT NULL, advisory_digest TEXT,
  created_at TEXT NOT NULL, finished_at TEXT);
CREATE INDEX IF NOT EXISTS run_status ON run(status);
CREATE TABLE IF NOT EXISTS coverage(
  run_id TEXT NOT NULL REFERENCES run(id), adapter TEXT NOT NULL, asset TEXT NOT NULL,
  state TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(run_id, adapter, asset));
CREATE TABLE IF NOT EXISTS evidence(
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES run(id), adapter TEXT NOT NULL,
  rule_id TEXT NOT NULL, digest TEXT NOT NULL, json TEXT NOT NULL, UNIQUE(run_id, digest));
CREATE INDEX IF NOT EXISTS evidence_run ON evidence(run_id);
CREATE TABLE IF NOT EXISTS finding(
  id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE, fingerprint_version TEXT NOT NULL,
  adapter TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
  confidence TEXT NOT NULL, locator_json TEXT NOT NULL, first_seen_run TEXT NOT NULL, last_seen_run TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS occurrence(
  finding_id TEXT NOT NULL REFERENCES finding(id), evidence_id TEXT NOT NULL REFERENCES evidence(id),
  run_id TEXT NOT NULL REFERENCES run(id), PRIMARY KEY(finding_id, evidence_id));
CREATE INDEX IF NOT EXISTS occurrence_run ON occurrence(run_id);
CREATE TABLE IF NOT EXISTS decision(
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES finding(id), revision INTEGER NOT NULL,
  state TEXT NOT NULL, actor TEXT NOT NULL, role TEXT NOT NULL, reason TEXT NOT NULL,
  expires_at TEXT, comparison_id TEXT, created_at TEXT NOT NULL, UNIQUE(finding_id, revision));
CREATE TABLE IF NOT EXISTS comparison(
  id TEXT PRIMARY KEY, baseline_run TEXT NOT NULL, candidate_run TEXT NOT NULL,
  compatible INTEGER NOT NULL, result_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gate_result(
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, policy_digest TEXT NOT NULL, verdict TEXT NOT NULL,
  reasons_json TEXT NOT NULL, evaluated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_event(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL, entity TEXT NOT NULL,
  detail_json TEXT NOT NULL, ts TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
"""

# --- migration 2: projects, scope revisions, jobs, auth, policy revisions, exports ------------
V2 = """
CREATE TABLE project(
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, created_at TEXT NOT NULL);

ALTER TABLE scope ADD COLUMN project_id TEXT REFERENCES project(id);
ALTER TABLE scope ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;
ALTER TABLE scope ADD COLUMN fixture_profile TEXT;
ALTER TABLE scope ADD COLUMN revoked_by TEXT;

INSERT INTO project(id, name, description, created_by, created_at)
  SELECT 'prj_' || substr(id, 5), 'legacy-' || substr(id, 5), 'Imported from a 0.1 beta workspace',
         approved_by, created_at FROM scope;
UPDATE scope SET project_id = 'prj_' || substr(id, 5) WHERE project_id IS NULL;
CREATE INDEX scope_project ON scope(project_id, revision);

ALTER TABLE snapshot ADD COLUMN project_id TEXT REFERENCES project(id);
ALTER TABLE snapshot ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'directory';
ALTER TABLE snapshot ADD COLUMN source_purged_at TEXT;
UPDATE snapshot SET project_id = (SELECT project_id FROM scope WHERE scope.id = snapshot.scope_id);
CREATE INDEX snapshot_project ON snapshot(project_id, created_at);

ALTER TABLE run ADD COLUMN project_id TEXT REFERENCES project(id);
ALTER TABLE run ADD COLUMN actor TEXT NOT NULL DEFAULT 'local';
ALTER TABLE run ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0;
ALTER TABLE run ADD COLUMN status_reason TEXT;
ALTER TABLE run ADD COLUMN started_at TEXT;
UPDATE run SET project_id = (SELECT project_id FROM snapshot WHERE snapshot.id = run.snapshot_id);
CREATE INDEX run_project ON run(project_id, created_at);

-- findings become project-scoped: rebuild the table without the global UNIQUE(fingerprint)
CREATE TABLE finding_v2(
  id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES project(id), fingerprint TEXT NOT NULL,
  fingerprint_version TEXT NOT NULL, adapter TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL,
  severity TEXT NOT NULL, confidence TEXT NOT NULL, locator_json TEXT NOT NULL,
  first_seen_run TEXT NOT NULL, last_seen_run TEXT NOT NULL, UNIQUE(project_id, fingerprint));
INSERT INTO finding_v2
  SELECT f.id, (SELECT project_id FROM run WHERE run.id = f.first_seen_run), f.fingerprint,
         f.fingerprint_version, f.adapter, f.rule_id, f.title, f.severity, f.confidence, f.locator_json,
         f.first_seen_run, f.last_seen_run FROM finding f;
DROP TABLE finding;
ALTER TABLE finding_v2 RENAME TO finding;
CREATE INDEX finding_project ON finding(project_id, fingerprint);

ALTER TABLE comparison ADD COLUMN project_id TEXT;
ALTER TABLE comparison ADD COLUMN problems_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE comparison ADD COLUMN created_by TEXT NOT NULL DEFAULT 'local';

CREATE TABLE attempt(
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES run(id), adapter TEXT NOT NULL,
  attempt_no INTEGER NOT NULL, status TEXT NOT NULL, lease_token TEXT, lease_until TEXT,
  isolation TEXT, started_at TEXT, finished_at TEXT, exit_detail TEXT,
  result_json TEXT, UNIQUE(run_id, adapter, attempt_no));
CREATE INDEX attempt_run ON attempt(run_id, status);

CREATE TABLE association(
  id TEXT PRIMARY KEY, comparison_id TEXT NOT NULL REFERENCES comparison(id),
  baseline_finding TEXT NOT NULL REFERENCES finding(id), candidate_finding TEXT NOT NULL REFERENCES finding(id),
  kind TEXT NOT NULL, confidence TEXT NOT NULL, state TEXT NOT NULL,
  decided_by TEXT, decided_at TEXT, UNIQUE(comparison_id, baseline_finding, candidate_finding));

CREATE TABLE policy_revision(
  id TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE, config_json TEXT NOT NULL,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL);
ALTER TABLE gate_result ADD COLUMN policy_revision_id TEXT;
ALTER TABLE gate_result ADD COLUMN baseline_run TEXT;
ALTER TABLE gate_result ADD COLUMN explanation_digest TEXT;

CREATE TABLE export(
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES run(id), format TEXT NOT NULL,
  blob_digest TEXT NOT NULL, size INTEGER NOT NULL, filename TEXT NOT NULL, manifest_json TEXT NOT NULL,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL);

CREATE TABLE user(
  id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, role TEXT NOT NULL, password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL, disabled_at TEXT);
CREATE TABLE session(
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES user(id), csrf_token TEXT NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT);
CREATE TABLE login_attempt(username TEXT NOT NULL, ts TEXT NOT NULL, ok INTEGER NOT NULL);
CREATE INDEX login_attempt_user ON login_attempt(username, ts);

CREATE TABLE idempotency(
  key TEXT NOT NULL, actor TEXT NOT NULL, route TEXT NOT NULL, request_hash TEXT NOT NULL,
  response_json TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(key, actor, route));
"""

MIGRATIONS = {1: V1, 2: V2}
GENESIS = "sha256:" + "0" * 64


class SchemaError(Exception):
    pass


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def iso(ts: datetime | None) -> str | None:
    return ts.astimezone(UTC).isoformat().replace("+00:00", "Z") if ts else None


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


def schema_version_of(db: sqlite3.Connection) -> int:
    has_meta = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").fetchone()
    if not has_meta:
        return 0
    row = db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
    return int(row[0]) if row else 0


def migrate(db: sqlite3.Connection) -> list[int]:
    """Bring ``db`` up to SCHEMA_VERSION. Each step runs in its own transaction."""
    current = schema_version_of(db)
    if current > SCHEMA_VERSION:
        raise SchemaError(f"database schema {current} is newer than this WebAegis ({SCHEMA_VERSION})")
    applied = []
    db.execute("PRAGMA foreign_keys=OFF")  # table rebuilds need this; re-enabled below
    try:
        for version in range(current + 1, SCHEMA_VERSION + 1):
            db.execute("BEGIN IMMEDIATE")
            try:
                for statement in _statements(MIGRATIONS[version]):
                    db.execute(statement)
                db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?)", (str(version),))
                problems = db.execute("PRAGMA foreign_key_check").fetchall()
                if problems:
                    raise SchemaError(f"migration {version} left {len(problems)} broken references")
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
            applied.append(version)
    finally:
        db.execute("PRAGMA foreign_keys=ON")
    return applied


def _statements(script: str) -> list[str]:
    lines = [ln for ln in script.splitlines() if not ln.strip().startswith("--")]
    return [s.strip() for s in "\n".join(lines).split(";") if s.strip()]


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.applied_migrations = migrate(self.db)
        self.db.execute("PRAGMA foreign_keys=ON")

    def close(self) -> None:
        self.db.close()

    # --- small helpers -------------------------------------------------------------
    def one(self, sql: str, *args):
        return self.db.execute(sql, args).fetchone()

    def all(self, sql: str, *args):
        return self.db.execute(sql, args).fetchall()

    def transaction(self):
        return _Tx(self.db)

    @property
    def schema_version(self) -> int:
        return schema_version_of(self.db)

    # --- audit (C018) ----------------------------------------------------------------
    def audit(self, actor: str, action: str, entity: str, detail: dict | None = None) -> None:
        prev = self.one("SELECT hash FROM audit_event ORDER BY seq DESC LIMIT 1")
        prev_hash = prev["hash"] if prev else GENESIS
        ts = iso(utcnow())
        detail_json = canonical_json(detail or {})
        digest = _event_hash(prev_hash, actor, action, entity, detail_json, ts)
        self.db.execute(
            "INSERT INTO audit_event(actor, action, entity, detail_json, ts, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
            (actor, action, entity, detail_json, ts, prev_hash, digest),
        )

    def audit_head(self) -> dict:
        row = self.one("SELECT seq, hash FROM audit_event ORDER BY seq DESC LIMIT 1")
        return {"seq": row["seq"], "hash": row["hash"]} if row else {"seq": 0, "hash": GENESIS}

    def verify_audit(self, checkpoint: dict | None = None) -> tuple[bool, int, int | None]:
        """Recompute the chain. Returns (ok, events checked, first bad sequence number).

        With a ``checkpoint`` ({seq, hash} recorded earlier and kept somewhere else), the
        chain must also still contain that exact event: this catches a rewrite of every
        record after the checkpoint and a truncation, which a self-consistent chain hides.
        """
        prev_hash = GENESIS
        rows = self.all("SELECT * FROM audit_event ORDER BY seq")
        for row in rows:
            expected = _event_hash(prev_hash, row["actor"], row["action"], row["entity"], row["detail_json"], row["ts"])
            if row["prev_hash"] != prev_hash or row["hash"] != expected:
                return False, len(rows), row["seq"]
            prev_hash = row["hash"]
        if checkpoint and checkpoint.get("seq"):
            at = next((r for r in rows if r["seq"] == checkpoint["seq"]), None)
            if at is None or at["hash"] != checkpoint["hash"]:
                return False, len(rows), int(checkpoint["seq"])
        return True, len(rows), None


def _event_hash(prev_hash: str, actor: str, action: str, entity: str, detail_json: str, ts: str) -> str:
    body = canonical_json({"actor": actor, "action": action, "entity": entity, "detail": detail_json, "ts": ts})
    return "sha256:" + hashlib.sha256((prev_hash + body).encode()).hexdigest()


class _Tx:
    def __init__(self, db: sqlite3.Connection):
        self.db = db

    def __enter__(self):
        self.db.execute("BEGIN IMMEDIATE")
        return self.db

    def __exit__(self, exc_type, exc, tb):
        self.db.execute("ROLLBACK" if exc_type else "COMMIT")
        return False


def loads(value: str | None):
    return json.loads(value) if value else None
