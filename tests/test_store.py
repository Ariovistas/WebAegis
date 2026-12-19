"""Schema migrations and the audit hash chain."""

import sqlite3

import pytest

from webaegis.store import MIGRATIONS, SCHEMA_VERSION, SchemaError, Store


def _v1_database(path):
    db = sqlite3.connect(path)
    db.executescript(MIGRATIONS[1])
    db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', '1')")
    db.execute("INSERT INTO scope(id, root, approved_by, purpose, expires_at, revoked_at, digest, created_at) "
               "VALUES ('scp_old1', '/tmp/x', 'beta-user', 'legacy', '2099-01-01T00:00:00+00:00', NULL, 'sha256:x', "
               "'2026-01-01T00:00:00+00:00')")
    db.commit()
    db.close()


def test_fresh_store_is_at_latest_schema(tmp_path):
    s = Store(tmp_path / "w.db")
    assert s.schema_version == SCHEMA_VERSION
    s.close()


def test_beta_database_is_migrated_with_a_legacy_project(tmp_path):
    _v1_database(tmp_path / "w.db")
    s = Store(tmp_path / "w.db")
    assert s.schema_version == SCHEMA_VERSION
    scope = s.one("SELECT * FROM scope WHERE id='scp_old1'")
    project = s.one("SELECT * FROM project WHERE id=?", scope["project_id"])
    assert project and project["name"].startswith("legacy")
    assert s.db.execute("PRAGMA foreign_key_check").fetchall() == []
    s.close()


def test_migration_is_idempotent(tmp_path):
    _v1_database(tmp_path / "w.db")
    Store(tmp_path / "w.db").close()
    s = Store(tmp_path / "w.db")
    assert s.schema_version == SCHEMA_VERSION
    s.close()


def test_newer_schema_is_refused(tmp_path):
    s = Store(tmp_path / "w.db")
    s.db.execute("UPDATE meta SET value='99' WHERE key='schema_version'")
    s.close()
    with pytest.raises(SchemaError):
        Store(tmp_path / "w.db")


def _chain(tmp_path, n=5):
    s = Store(tmp_path / "a.db")
    for i in range(n):
        with s.transaction():
            s.audit("tester", "thing.happen", f"e{i}", {"i": i})
    return s


def test_audit_chain_verifies_and_detects_edits(tmp_path):
    s = _chain(tmp_path)
    ok, n, bad = s.verify_audit()
    assert ok and n == 5 and bad is None
    s.db.execute("UPDATE audit_event SET detail_json='{\"i\": 99}' WHERE seq=3")
    ok, _, bad = s.verify_audit()
    assert not ok and bad == 3
    s.close()


def test_checkpoint_detects_truncation(tmp_path):
    s = _chain(tmp_path)
    head = s.audit_head()
    s.db.execute("DELETE FROM audit_event WHERE seq >= 4")
    ok, _, _ = s.verify_audit()
    assert ok  # a truncated chain is still self-consistent...
    ok, _, _ = s.verify_audit(head)
    assert not ok  # ...but not against a checkpoint kept elsewhere
    s.close()


def test_audit_head_moves(tmp_path):
    s = _chain(tmp_path, 2)
    first = s.audit_head()
    with s.transaction():
        s.audit("tester", "more", "e9", {})
    assert s.audit_head()["seq"] == first["seq"] + 1
    assert s.audit_head()["hash"] != first["hash"]
    s.close()
