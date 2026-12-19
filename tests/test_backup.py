"""Backup, verify, restore, retention and audit checkpoints (C018)."""

import json
from datetime import timedelta

import pytest

from webaegis.backup import (
    BackupError,
    apply_retention,
    create_backup,
    read_last_checkpoint,
    restore_backup,
    verify_backup,
    write_checkpoint,
)
from webaegis.store import iso, utcnow
from webaegis.workspace import Workspace


def test_backup_roundtrip_keeps_findings_and_decisions(ws, two_runs, tmp_path):
    base, _ = two_runs
    f = ws.findings(base)[0]
    ws.decide(f["id"], "confirmed", actor="t", role="operator", reason="seen")
    ws.export(base, "sarif")
    create_backup(ws, tmp_path / "bk")
    ok, problems, manifest = verify_backup(tmp_path / "bk")
    assert ok and not problems and manifest["schema_version"] == ws.store.schema_version
    restore_backup(tmp_path / "bk", tmp_path / "restored")
    r = Workspace(tmp_path / "restored")
    assert [x["id"] for x in r.findings(base)] == [x["id"] for x in ws.findings(base)]
    assert r.get_finding(f["id"])["state"] == "confirmed"
    exp = r.list_exports(base)[0]
    data, _ = r.read_export(exp["id"])
    assert json.loads(data)["version"] == "2.1.0"
    assert r.store.verify_audit()[0]
    r.close()


def test_backup_excludes_staged_source(ws, two_runs, tmp_path):
    create_backup(ws, tmp_path / "bk")
    assert not (tmp_path / "bk" / "staging").exists()
    assert not any("staging" in p.parts for p in (tmp_path / "bk").rglob("*"))


def test_tampered_backup_fails_verification(ws, two_runs, tmp_path):
    create_backup(ws, tmp_path / "bk")
    (tmp_path / "bk" / "config.json").write_text("{}")
    ok, problems, _ = verify_backup(tmp_path / "bk")
    assert not ok and any("digest mismatch" in p for p in problems)
    with pytest.raises(BackupError):
        restore_backup(tmp_path / "bk", tmp_path / "restored")


def test_extra_file_in_backup_is_flagged(ws, tmp_path):
    create_backup(ws, tmp_path / "bk")
    (tmp_path / "bk" / "surprise.txt").write_text("x")
    ok, problems, _ = verify_backup(tmp_path / "bk")
    assert not ok and any("not listed" in p for p in problems)


def test_restore_refuses_non_empty_target(ws, tmp_path):
    create_backup(ws, tmp_path / "bk")
    (tmp_path / "busy").mkdir()
    (tmp_path / "busy" / "x").write_text("x")
    with pytest.raises(BackupError):
        restore_backup(tmp_path / "bk", tmp_path / "busy")


def test_backup_refuses_non_empty_destination(ws, tmp_path):
    (tmp_path / "bk").mkdir()
    (tmp_path / "bk" / "x").write_text("x")
    with pytest.raises(BackupError):
        create_backup(ws, tmp_path / "bk")


def test_restored_snapshots_are_marked_purged(ws, two_runs, tmp_path):
    create_backup(ws, tmp_path / "bk")
    restore_backup(tmp_path / "bk", tmp_path / "restored")
    r = Workspace(tmp_path / "restored")
    assert all(s["source_purged_at"] for s in r.list_snapshots())
    r.close()


def test_retention_purges_old_staging_only(ws, two_runs):
    base, _ = two_runs
    snap_id = ws.get_run(base)["snapshot_id"]
    with ws.store.transaction() as db:
        db.execute("UPDATE snapshot SET created_at=? WHERE id=?", (iso(utcnow() - timedelta(days=40)), snap_id))
    purged = apply_retention(ws, 30)
    assert purged == [snap_id]
    assert ws.get_snapshot(snap_id)["source_purged_at"]
    assert ws.findings(base)  # evidence survives
    from webaegis.snapshot import SnapshotError
    with pytest.raises(SnapshotError):
        ws.queue_run(snap_id)
    assert apply_retention(ws, 30) == []


def test_checkpoint_file_roundtrip(ws, two_runs, tmp_path):
    rec = write_checkpoint(ws, tmp_path / "chk" / "audit.jsonl")
    last = read_last_checkpoint(tmp_path / "chk" / "audit.jsonl")
    assert last["seq"] == rec["seq"] and last["hash"] == rec["hash"]
    assert ws.store.verify_audit(last)[0]
    assert read_last_checkpoint(tmp_path / "missing.jsonl") is None
