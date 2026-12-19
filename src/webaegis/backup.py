"""Backup, verify, restore and retention (plan capability C018).

A backup is a directory holding:

* ``webaegis.db`` - a consistent copy taken with SQLite's online backup API (safe while
  the service runs);
* ``blobs/`` - the content-addressed export store;
* ``config.json``;
* ``BACKUP.json`` - a manifest with the SHA-256 of every file, the schema version, the
  audit-chain head at backup time and the WebAegis version.

Staged snapshot files are *not* backed up: they are copies of customer source that can be
re-created from the source tree, and keeping them out narrows what a backup exposes.
Restored workspaces therefore show older snapshots as purged; their runs, findings,
decisions and exports are intact.

Restore only writes into an empty directory, verifies every digest first, re-checks the
audit chain, and then opens the database so any pending schema migration runs.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
from datetime import timedelta
from pathlib import Path

from . import __version__
from .snapshot import remove_staging
from .store import SCHEMA_VERSION, Store, iso, utcnow

MANIFEST = "BACKUP.json"


class BackupError(Exception):
    pass


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def create_backup(ws, dest: Path, actor: str = "local") -> dict:
    dest = Path(dest)
    if dest.exists() and any(dest.iterdir()):
        raise BackupError(f"{dest} is not empty")
    dest.mkdir(parents=True, exist_ok=True)
    target = sqlite3.connect(dest / "webaegis.db")
    with target:
        ws.store.db.backup(target)
    target.close()
    shutil.copy2(ws.home / "config.json", dest / "config.json")
    blobs = ws.home / "blobs"
    if blobs.exists():
        shutil.copytree(blobs, dest / "blobs")
    files = {}
    for p in sorted(dest.rglob("*")):
        if p.is_file() and p.name != MANIFEST:
            files[p.relative_to(dest).as_posix()] = {"sha256": _sha(p), "size": p.stat().st_size}
    manifest = {"webaegis_backup": 1, "tool_version": __version__, "schema_version": ws.store.schema_version,
                "created_at": iso(utcnow()), "audit_head": ws.store.audit_head(), "files": files}
    (dest / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    with ws.store.transaction():
        ws.store.audit(actor, "backup.create", dest.name, {"files": len(files), "audit_head": manifest["audit_head"]})
    return manifest


def verify_backup(src: Path) -> tuple[bool, list[str], dict | None]:
    src = Path(src)
    problems: list[str] = []
    try:
        manifest = json.loads((src / MANIFEST).read_text())
    except (OSError, json.JSONDecodeError):
        return False, ["BACKUP.json missing or unreadable"], None
    if manifest.get("webaegis_backup") != 1:
        return False, ["not a WebAegis backup"], manifest
    if int(manifest.get("schema_version", 0)) > SCHEMA_VERSION:
        problems.append(f"backup schema {manifest['schema_version']} is newer than this WebAegis ({SCHEMA_VERSION})")
    listed = manifest.get("files", {})
    for rel, meta in sorted(listed.items()):
        path = src / rel
        if ".." in Path(rel).parts or Path(rel).is_absolute():
            problems.append(f"{rel}: unsafe path")
        elif not path.is_file():
            problems.append(f"{rel}: missing")
        elif _sha(path) != meta.get("sha256"):
            problems.append(f"{rel}: digest mismatch")
    for p in src.rglob("*"):
        rel = p.relative_to(src).as_posix()
        if p.is_file() and rel != MANIFEST and rel not in listed:
            problems.append(f"{rel}: not listed in the manifest")
    return not problems, problems, manifest


def restore_backup(src: Path, home: Path) -> dict:
    ok, problems, manifest = verify_backup(src)
    if not ok:
        raise BackupError("backup failed verification: " + "; ".join(problems[:5]))
    home = Path(home)
    if home.exists() and any(home.iterdir()):
        raise BackupError(f"{home} is not empty; restore only into a new directory")
    home.mkdir(parents=True, exist_ok=True)
    for rel in manifest["files"]:
        out = home / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(Path(src) / rel, out)
    for sub in ("staging", "exports", "blobs"):
        (home / sub).mkdir(exist_ok=True)
    store = Store(home / "webaegis.db")  # runs any pending migration
    try:
        ok_chain, n, bad = store.verify_audit(manifest.get("audit_head"))
        if not ok_chain:
            raise BackupError(f"restored audit chain is broken at event {bad}")
        now = iso(utcnow())
        with store.transaction() as db:
            db.execute("UPDATE snapshot SET source_purged_at=? WHERE source_purged_at IS NULL", (now,))
            db.execute("UPDATE run SET status='FAILED', status_reason='interrupted by backup/restore', finished_at=? "
                       "WHERE status IN ('QUEUED','RUNNING')", (now,))
            store.audit("system", "backup.restore", Path(src).name, {"events_before": n})
        return {"events": n, "schema_version": store.schema_version}
    finally:
        store.close()


def apply_retention(ws, days: int | None = None, actor: str = "local") -> list[str]:
    """Delete staged source copies older than ``days`` (default: staging_retention_days).

    Only staging is purged. Evidence, findings, decisions, comparisons, exports and the
    audit chain are kept. A snapshot whose files are purged can no longer be re-run.
    """
    days = int(days if days is not None else ws.config.get("staging_retention_days", 30))
    cutoff = iso(utcnow() - timedelta(days=days))
    purged = []
    rows = ws.store.all(
        """SELECT s.id, s.staging FROM snapshot s WHERE s.source_purged_at IS NULL AND s.created_at < ?
           AND NOT EXISTS (SELECT 1 FROM run r WHERE r.snapshot_id=s.id AND r.status IN ('QUEUED','RUNNING'))""",
        cutoff)
    for row in rows:
        staging = Path(row["staging"])
        if staging.resolve().parent != (ws.home / "staging").resolve():
            continue  # never delete outside the workspace's own staging area
        remove_staging(staging)
        purged.append(row["id"])
    if purged:
        with ws.store.transaction() as db:
            now = iso(utcnow())
            db.executemany("UPDATE snapshot SET source_purged_at=? WHERE id=?", [(now, sid) for sid in purged])
            ws.store.audit(actor, "retention.purge_staging", "-", {"snapshots": purged, "older_than_days": days})
    return purged


def write_checkpoint(ws, path: Path, actor: str = "local") -> dict:
    """Append the current audit head to a checkpoint file kept outside the workspace.
    Later, ``verify_audit(checkpoint)`` detects a rewrite of everything after it."""
    head = ws.store.audit_head()
    record = {**head, "at": iso(utcnow())}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")
    with ws.store.transaction():
        ws.store.audit(actor, "audit.checkpoint", "-", head)
    return record


def read_last_checkpoint(path: Path) -> dict | None:
    try:
        lines = [ln for ln in Path(path).read_text().splitlines() if ln.strip()]
    except OSError:
        return None
    return json.loads(lines[-1]) if lines else None
