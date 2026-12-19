import os

import pytest

from webaegis.snapshot import Asset, SnapshotError, SnapshotView, build_snapshot


def _tree(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def test_same_content_in_different_dirs_gives_same_manifest(tmp_path):
    files = {"a.py": "print(1)\n", "lib/b.js": "let x = 1;\n"}
    _tree(tmp_path / "one", files)
    _tree(tmp_path / "two", files)
    m1 = build_snapshot(tmp_path / "one", tmp_path / "s1")
    m2 = build_snapshot(tmp_path / "two", tmp_path / "s2")
    assert m1.digest == m2.digest
    assert [a.path for a in m1.assets] == ["a.py", "lib/b.js"]


def test_symlinks_and_vcs_dirs_are_excluded_with_reasons(tmp_path):
    src = tmp_path / "src"
    _tree(src, {"app.py": "x = 1\n", ".git/config": "[core]\n"})
    (tmp_path / "outside.txt").write_text("secret elsewhere\n")
    os.symlink(tmp_path / "outside.txt", src / "link.txt")
    m = build_snapshot(src, tmp_path / "stage")
    reasons = {e["path"]: e["reason"] for e in m.exclusions}
    assert reasons["link.txt"] == "symlink-not-followed"
    assert reasons[".git/"] == "excluded-directory"
    assert [a.path for a in m.assets] == ["app.py"]


def test_case_collision_is_rejected(tmp_path):
    src = tmp_path / "src"
    _tree(src, {"Readme.md": "a", "README.md": "b"})
    if len(list(src.iterdir())) < 2:
        pytest.skip("case-insensitive file system")
    with pytest.raises(SnapshotError):
        build_snapshot(src, tmp_path / "stage")


def test_tampered_staging_file_is_detected(tmp_path):
    _tree(tmp_path / "src", {"a.py": "x = 1\n"})
    m = build_snapshot(tmp_path / "src", tmp_path / "stage")
    staged = tmp_path / "stage" / "a.py"
    os.chmod(staged, 0o600)
    staged.write_text("x = 2\n")
    view = SnapshotView(tmp_path / "stage", [Asset(**a.__dict__) for a in m.assets])
    with pytest.raises(SnapshotError):
        view.read_text("a.py")


def test_snapshot_needs_an_approved_scope(ws, tmp_path):
    other = tmp_path / "not-approved"
    _tree(other, {"a.py": "x = 1\n"})
    with pytest.raises(SnapshotError):
        ws.snapshot(other)


def test_revoked_scope_blocks_new_snapshots_and_runs(ws, fixtures_copy):
    sid = ws.snapshot(fixtures_copy / "sample-app")
    scope_id = ws.get_snapshot(sid)["scope_id"]
    ws.revoke_scope(scope_id, "tester")
    with pytest.raises(SnapshotError):
        ws.snapshot(fixtures_copy / "sample-app")
    with pytest.raises(SnapshotError):
        ws.analyze(sid)
