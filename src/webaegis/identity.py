"""Deterministic finding identity (plan capability C011).

Fingerprint scheme ``fp1`` groups repeated observations of the same issue across runs
without collapsing distinct assets, ecosystems or advisories:

* static source rules: rule + path + hash of the normalized matching line + ordinal
  (so a line moving up or down keeps its identity, while editing the line changes it);
* secrets: rule + path + line number (secret values are never hashed for identity);
* dependencies: ecosystem + package + version + advisory + lockfile;
* OpenAPI: rule + spec path + JSON Pointer;
* HTTP: rule + recording + exchange + header (+ cookie name).
"""

from __future__ import annotations

import hashlib
from collections import defaultdict

from .contract import Evidence, canonical_json

FINGERPRINT_VERSION = "fp1"


def _parts(ev: Evidence) -> list:
    loc = ev.locator
    if loc.kind == "source" and ev.adapter == "static":
        return [ev.adapter, ev.rule_id, loc.path, ev.meta.get("line_fingerprint", "")]
    if loc.kind == "source":
        return [ev.adapter, ev.rule_id, loc.path, loc.start_line]
    if loc.kind == "dependency":
        return [ev.adapter, loc.ecosystem, loc.name, loc.version, ev.meta.get("advisory_id", ev.rule_id), loc.lockfile]
    if loc.kind == "spec":
        return [ev.adapter, ev.rule_id, loc.path, loc.pointer]
    return [ev.adapter, ev.rule_id, loc.recording, loc.exchange, loc.header, ev.meta.get("cookie")]


def fingerprints(evidence: list[Evidence]) -> list[str]:
    """Fingerprint each evidence item; identical keys get an ordinal in line order."""
    counters: dict[str, int] = defaultdict(int)
    out = []
    for ev in evidence:
        key = canonical_json(_parts(ev))
        ordinal = counters[key]
        counters[key] += 1
        raw = canonical_json([FINGERPRINT_VERSION, key, ordinal])
        out.append(f"{FINGERPRINT_VERSION}:" + hashlib.sha256(raw.encode()).hexdigest())
    return out


def finding_id(fingerprint: str, project_id: str | None = None) -> str:
    """Stable finding id. Findings are project-scoped, so the project is part of the id."""
    if project_id is None:
        return "fnd_" + fingerprint.split(":", 1)[1][:12]
    return "fnd_" + hashlib.sha256(f"{project_id}|{fingerprint}".encode()).hexdigest()[:12]


def asset_of(locator: dict) -> str:
    kind = locator["kind"]
    if kind in ("source", "spec"):
        return locator["path"]
    if kind == "dependency":
        return locator["lockfile"]
    return locator["recording"]


def location_label(locator: dict) -> str:
    kind = locator["kind"]
    if kind == "source":
        return f"{locator['path']}:{locator['start_line']}"
    if kind == "dependency":
        return f"{locator['lockfile']} ({locator['ecosystem']} {locator['name']} {locator['version']})"
    if kind == "spec":
        return f"{locator['path']}#{locator['pointer']}"
    header = f" [{locator['header']}]" if locator.get("header") else ""
    return f"{locator['recording']} :: {locator['exchange']}{header}"
