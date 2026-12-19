"""Immutable source snapshots (plan capabilities C001/C002).

A snapshot is a frozen manifest of regular files under an approved root: sorted relative
POSIX paths, SHA-256 digests, sizes and explicit exclusions with reasons. Files are copied
into a private staging area while hashing, so adapters analyze exactly what the manifest
describes, even if the working tree changes afterwards.

Nothing in the repository is executed: no hooks, build scripts or package managers.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from .contract import canonical_json

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 5_000
EXCLUDED_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".webaegis"}

LANGUAGE_BY_SUFFIX = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".txt": "text",
    ".md": "markdown",
    ".html": "html",
    ".env": "dotenv",
    ".toml": "toml",
    ".cfg": "ini",
    ".ini": "ini",
}


class SnapshotError(Exception):
    pass


@dataclass
class Asset:
    path: str
    sha256: str
    size: int
    language: str


@dataclass
class Manifest:
    root_name: str
    assets: list[Asset] = field(default_factory=list)
    exclusions: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "schema_version": "webaegis.manifest/1",
            "assets": [a.__dict__ for a in self.assets],
            "exclusions": self.exclusions,
        }

    @property
    def digest(self) -> str:
        # The root's location and name are not part of the identity: identical content in
        # two directories produces the same manifest digest (plan test T02-A).
        return "sha256:" + hashlib.sha256(canonical_json(self.to_dict()).encode()).hexdigest()


def language_for(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    if name.startswith(".env"):
        return "dotenv"
    if name == "package-lock.json":
        return "npm-lock"
    if name.startswith("requirements") and name.endswith(".txt"):
        return "pip-requirements"
    if name == "poetry.lock":
        return "poetry-lock"
    if name == "Pipfile.lock":
        return "pipfile-lock"
    if name.endswith(".zap.json"):
        return "zap-report"
    return LANGUAGE_BY_SUFFIX.get(Path(name).suffix.lower(), "other")


def _looks_binary(sample: bytes) -> bool:
    return b"\x00" in sample


def build_snapshot(root: Path, staging_dir: Path) -> Manifest:
    """Walk ``root`` without following links and copy eligible files into ``staging_dir``."""
    root = Path(root)
    if not root.is_dir():
        raise SnapshotError("source root is not a directory")
    root = root.resolve(strict=True)
    staging_dir.mkdir(parents=True, exist_ok=False)
    manifest = Manifest(root_name=root.name)
    seen_folded: dict[str, str] = {}

    def exclude(rel: str, reason: str) -> None:
        manifest.exclusions.append({"path": rel, "reason": reason})

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir else d
            full = Path(dirpath, d)
            if full.is_symlink():
                exclude(rel + "/", "symlink-not-followed")
            elif d in EXCLUDED_DIRS:
                exclude(rel + "/", "excluded-directory")
            else:
                keep.append(d)
        dirnames[:] = keep

        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            full = Path(dirpath, name)
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                exclude(rel, "symlink-not-followed")
                continue
            if not stat.S_ISREG(st.st_mode):
                exclude(rel, "not-a-regular-file")
                continue
            folded = unicodedata.normalize("NFC", rel).casefold()
            if folded in seen_folded:
                raise SnapshotError(f"ambiguous paths differ only by case or Unicode form: {rel}")
            seen_folded[folded] = rel
            if st.st_size > MAX_FILE_BYTES:
                exclude(rel, "too-large")
                continue
            if len(manifest.assets) >= MAX_FILES:
                raise SnapshotError(f"more than {MAX_FILES} files; reduce the scope")

            data = _read_stable(full, st)
            if _looks_binary(data[:8192]):
                exclude(rel, "binary")
                continue
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            target = staging_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            os.chmod(target, 0o400)
            manifest.assets.append(Asset(rel, digest, len(data), language_for(rel)))

    manifest.assets.sort(key=lambda a: a.path)
    manifest.exclusions.sort(key=lambda e: e["path"])
    return manifest


def _read_stable(full: Path, st: os.stat_result) -> bytes:
    """Read a file and fail if it changed while being read (plan test T02-C)."""
    fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
        after = os.lstat(full)
    except OSError as exc:  # pragma: no cover - platform dependent
        raise SnapshotError(f"could not read {full.name}") from exc
    if len(data) != st.st_size or after.st_mtime_ns != st.st_mtime_ns or after.st_size != st.st_size:
        raise SnapshotError("a file changed while the snapshot was taken; try again")
    return data


class SnapshotView:
    """Read-only access to a staged snapshot, verified against its manifest."""

    def __init__(self, staging_dir: Path, assets: list[Asset]):
        self.staging_dir = staging_dir
        self.assets = {a.path: a for a in assets}

    def read_text(self, path: str) -> str:
        asset = self.assets[path]
        data = (self.staging_dir / path).read_bytes()
        if "sha256:" + hashlib.sha256(data).hexdigest() != asset.sha256:
            raise SnapshotError(f"staged file does not match manifest: {path}")
        return data.decode("utf-8", errors="replace")

    def by_language(self, *languages: str) -> list[Asset]:
        return [a for a in self.assets.values() if a.language in languages]


def remove_staging(staging_dir: Path) -> None:
    if staging_dir.exists():
        for p in staging_dir.rglob("*"):
            if p.is_file():
                os.chmod(p, 0o600)
        shutil.rmtree(staging_dir)
