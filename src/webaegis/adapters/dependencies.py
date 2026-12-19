"""Dependency inventory and offline advisory matching (plan capability C005).

Reads ``requirements*.txt`` (exact ``name==version`` pins only), ``poetry.lock``,
``Pipfile.lock`` and npm ``package-lock.json`` (lockfile v1, v2 and v3) without installing or
resolving anything, then matches the inventory against a frozen advisory snapshot in OSV
JSON format. ``import_advisories`` builds such a snapshot from an OSV export (a JSON file,
a folder or a zip) with bounded decompression; it is a user-run offline refresh, and no
repository data is ever uploaded anywhere.

Missing advisory data is reported as *unavailable* coverage, never as "no matches".
An advisory match means a known affected version, not a proven reachable vulnerability.
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from ..contract import AdapterResult, Coverage, DependencyLocator, Evidence
from ..snapshot import SnapshotView

NAME = "dependencies"
VERSION = "1.0.0"
LANGUAGES = ("pip-requirements", "npm-lock", "poetry-lock", "pipfile-lock")
ECOSYSTEM = {"pip-requirements": "PyPI", "npm-lock": "npm", "poetry-lock": "PyPI", "pipfile-lock": "PyPI"}

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9,._-]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*(;.*)?$")
_SEVERITIES = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def canonical_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    packages, unsupported = [], []
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("--hash") or line.startswith("\\"):
            continue
        line = line.rstrip("\\").strip()
        m = _PIN.match(line)
        if m:
            packages.append((canonical_pypi_name(m.group(1)), m.group(3)))
        else:
            unsupported.append(line.split()[0][:80])
    return packages, unsupported


def parse_package_lock(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    data = json.loads(text)
    packages: dict[tuple[str, str], None] = {}
    unsupported: list[str] = []
    if isinstance(data.get("packages"), dict):  # lockfile v2/v3
        for key, meta in data["packages"].items():
            if not key or "node_modules/" not in key:
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            version = meta.get("version")
            if not version or meta.get("link"):
                unsupported.append(name)
                continue
            packages[(name, version)] = None
    elif isinstance(data.get("dependencies"), dict):  # lockfile v1
        stack = list(data["dependencies"].items())
        while stack:
            name, meta = stack.pop()
            if meta.get("version"):
                packages[(name, meta["version"])] = None
            stack.extend((meta.get("dependencies") or {}).items())
    else:
        raise ValueError("unsupported package-lock format")
    return sorted(packages), unsupported


def parse_poetry_lock(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    data = tomllib.loads(text)
    packages, unsupported = set(), []
    for pkg in data.get("package", []):
        name, version = pkg.get("name"), pkg.get("version")
        source = (pkg.get("source") or {}).get("type")
        if not name or not version or source in ("git", "url", "directory", "file"):
            unsupported.append(str(name or "?")[:80])
            continue
        packages.add((canonical_pypi_name(name), version))
    return sorted(packages), unsupported


def parse_pipfile_lock(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    data = json.loads(text)
    packages, unsupported = set(), []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            version = str((meta or {}).get("version", ""))
            if version.startswith("=="):
                packages.add((canonical_pypi_name(name), version[2:]))
            else:
                unsupported.append(name[:80])
    return sorted(packages), unsupported


PARSERS = {"pip-requirements": parse_requirements, "npm-lock": parse_package_lock,
           "poetry-lock": parse_poetry_lock, "pipfile-lock": parse_pipfile_lock}


def _version_key(version: str) -> tuple:
    """Simple ordering for release versions: numeric parts first, pre-releases before final."""
    main, _, pre = version.partition("-")
    nums = []
    for part in re.split(r"[.+]", main):
        m = re.match(r"(\d+)(.*)", part)
        if m:
            nums.append(int(m.group(1)))
            if m.group(2):
                pre = pre or m.group(2)
        else:
            pre = pre or part
    while len(nums) < 3:
        nums.append(0)
    return (tuple(nums), 0 if pre else 1, pre)


def _affected(version: str, affected: dict) -> bool:
    if version in affected.get("versions", []):
        return True
    vk = _version_key(version)
    for rng in affected.get("ranges", []):
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        introduced = None
        for event in rng.get("events", []):
            if "introduced" in event:
                introduced = event["introduced"]
            elif "fixed" in event and introduced is not None:
                lo = (0,) if introduced == "0" else _version_key(introduced)
                if (introduced == "0" or vk >= lo) and vk < _version_key(event["fixed"]):
                    return True
                introduced = None
            elif "last_affected" in event and introduced is not None:
                lo = (0,) if introduced == "0" else _version_key(introduced)
                if (introduced == "0" or vk >= lo) and vk <= _version_key(event["last_affected"]):
                    return True
                introduced = None
        if introduced is not None:
            if introduced == "0" or vk >= _version_key(introduced):
                return True
    return False


class AdvisoryDB:
    def __init__(self, records: list[dict], digest: str, generated_at: str | None):
        self.records = records
        self.digest = digest
        self.generated_at = generated_at

    @classmethod
    def load(cls, path: Path) -> AdvisoryDB:
        path = Path(path)
        files = sorted(path.glob("*.json")) if path.is_dir() else [path]
        records: list[dict] = []
        hasher = hashlib.sha256()
        generated_at = None
        for f in files:
            raw = f.read_bytes()
            hasher.update(raw)
            data = json.loads(raw)
            if isinstance(data, dict) and "advisories" in data:
                generated_at = data.get("generated_at", generated_at)
                records.extend(data["advisories"])
            elif isinstance(data, dict):
                records.append(data)
            else:
                records.extend(data)
        return cls(records, "sha256:" + hasher.hexdigest(), generated_at)

    def age_days(self, now: datetime | None = None) -> float | None:
        if not self.generated_at:
            return None
        ts = datetime.fromisoformat(self.generated_at.replace("Z", "+00:00"))
        return ((now or datetime.now(UTC)) - ts).total_seconds() / 86400

    def match(self, ecosystem: str, name: str, version: str) -> list[dict]:
        hits = []
        for rec in self.records:
            for aff in rec.get("affected", []):
                pkg = aff.get("package", {})
                if pkg.get("ecosystem") != ecosystem:
                    continue
                pname = canonical_pypi_name(pkg.get("name", "")) if ecosystem == "PyPI" else pkg.get("name")
                if pname == name and _affected(version, aff):
                    hits.append(rec)
                    break
        return hits


def _severity(rec: dict) -> str:
    sev = (rec.get("database_specific") or {}).get("severity", "")
    return _SEVERITIES.get(str(sev).upper(), "medium")


def run(view: SnapshotView, ctx: dict) -> AdapterResult:
    result = AdapterResult(adapter=NAME, adapter_version=VERSION)
    lockfiles = sorted(view.by_language(*LANGUAGES), key=lambda a: a.path)
    if not lockfiles:
        return result

    db_path = ctx.get("advisories")
    db = None
    if db_path and Path(db_path).exists():
        try:
            db = AdvisoryDB.load(Path(db_path))
            result.data_digest = db.digest
        except Exception:
            db = None
    if db is None:
        for asset in lockfiles:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="unavailable",
                                            reason="advisory-snapshot-missing"))
        return result

    for asset in lockfiles:
        ecosystem = ECOSYSTEM[asset.language]
        try:
            text = view.read_text(asset.path)
            packages, unsupported = PARSERS[asset.language](text)
        except Exception:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="failed", reason="unparseable-lockfile"))
            continue
        for name, version in packages:
            for rec in db.match(ecosystem, name, version):
                fixed = sorted({
                    e["fixed"] for aff in rec.get("affected", []) for r in aff.get("ranges", [])
                    for e in r.get("events", []) if "fixed" in e
                })
                aliases = sorted(rec.get("aliases", []))
                result.evidence.append(Evidence(
                    adapter=NAME,
                    adapter_version=VERSION,
                    rule_id=re.sub(r"[^A-Z0-9._-]", "-", rec["id"].upper())[:64],
                    title=f"{name} {version} matches advisory {rec['id']}",
                    message=(rec.get("summary") or "Known affected version.")[:400],
                    severity=_severity(rec),
                    confidence="high",
                    cwe=((rec.get("database_specific") or {}).get("cwe_ids") or [None])[0],
                    locator=DependencyLocator(lockfile=asset.path, ecosystem=ecosystem, name=name, version=version),
                    meta={
                        "advisory_id": rec["id"],
                        "aliases": aliases,
                        "fixed_versions": fixed,
                        "advisory_snapshot": db.digest,
                        "asvs": "V14.2.1",
                        "owasp": "A06",
                        "remediation": f"Upgrade {name} to {' or '.join(fixed)} or later." if fixed
                                       else f"No fixed version listed; review whether {name} can be replaced.",
                    },
                ))
        if unsupported:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="partial",
                                            reason=f"{len(unsupported)} unpinned or unsupported entries"))
        else:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="scanned",
                                            reason=f"{len(packages)} packages"))
    return result


# --- offline advisory refresh ------------------------------------------------------------------
MAX_ZIP_MEMBERS = 400_000
MAX_MEMBER_BYTES = 20 * 1024 * 1024
MAX_TOTAL_BYTES = 768 * 1024 * 1024
_KEEP = ("id", "aliases", "summary", "database_specific", "affected", "modified", "published", "withdrawn")


def _minimal(rec: dict) -> dict | None:
    if not isinstance(rec, dict) or not isinstance(rec.get("id"), str) or rec.get("withdrawn"):
        return None
    out = {k: rec[k] for k in _KEEP if k in rec and k != "withdrawn"}
    out["affected"] = [
        {k: a[k] for k in ("package", "ranges", "versions") if k in a}
        for a in rec.get("affected", []) if isinstance(a, dict)
    ]
    ds = out.get("database_specific") or {}
    out["database_specific"] = {k: ds[k] for k in ("severity", "cwe_ids") if k in ds}
    return out


def _records_from(data) -> list:
    if isinstance(data, dict) and "advisories" in data:
        return list(data["advisories"])
    return list(data) if isinstance(data, list) else [data]


def import_advisories(source: Path, dest_dir: Path, generated_at: str | None = None) -> tuple[Path, int, str]:
    """Normalize an OSV export into one snapshot file. Returns (path, record count, digest)."""
    source = Path(source)
    records: list[dict] = []
    if source.is_dir():
        for f in sorted(source.rglob("*.json")):
            if f.is_symlink() or f.stat().st_size > MAX_MEMBER_BYTES:
                continue
            records.extend(_records_from(json.loads(f.read_bytes())))
    elif zipfile.is_zipfile(source):
        total = 0
        with zipfile.ZipFile(source) as zf:
            members = [m for m in zf.infolist() if m.filename.endswith(".json") and not m.is_dir()]
            if len(members) > MAX_ZIP_MEMBERS:
                raise ValueError("advisory archive has too many files")
            for m in members:
                if m.file_size > MAX_MEMBER_BYTES or (m.compress_size and m.file_size / m.compress_size > 200):
                    raise ValueError("advisory archive member is too large or too compressed")
                total += m.file_size
                if total > MAX_TOTAL_BYTES:
                    raise ValueError("advisory archive expands beyond the size limit")
                with zf.open(m) as fh:
                    raw = fh.read(MAX_MEMBER_BYTES + 1)
                if len(raw) > MAX_MEMBER_BYTES:
                    raise ValueError("advisory archive member is larger than it claims")
                records.extend(_records_from(json.loads(raw)))
    else:
        data = json.loads(source.read_bytes())
        generated_at = generated_at or (data.get("generated_at") if isinstance(data, dict) else None)
        records.extend(_records_from(data))
    cleaned = sorted((r for r in (_minimal(x) for x in records) if r), key=lambda r: r["id"])
    stamp = generated_at or datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    body = json.dumps({"generated_at": stamp, "source": source.name[:120], "advisories": cleaned},
                      sort_keys=True, indent=1)
    digest = "sha256:" + hashlib.sha256(body.encode()).hexdigest()
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    out = dest_dir / f"advisories-{digest[7:19]}.json"
    out.write_text(body)
    return out, len(cleaned), digest
