"""Sanitized exports (C015): JSON evidence, SARIF 2.1.0, a standalone HTML report, CSV,
and a verifiable evidence bundle (zip of all of them plus a digest manifest).

Everything is built from already-sanitized records, so no source text or secret value
can appear. Files are written to a temporary name and renamed, so an interrupted export
never leaves a file that looks complete. CSV cells that start with a formula character
are prefixed with an apostrophe so a spreadsheet will not execute them.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import os
import tempfile
import zipfile
from pathlib import Path

from .contract import canonical_json

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def atomic_write_bytes(path: Path, data: bytes) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".webaegis-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return path


def to_json(bundle: dict) -> str:
    body = canonical_json({k: v for k, v in bundle.items()})
    manifest = {"schema_version": "webaegis.export/1", "content_sha256": hashlib.sha256(body.encode()).hexdigest()}
    return json.dumps({"export_manifest": manifest, **bundle}, indent=2, sort_keys=True) + "\n"


def to_sarif(bundle: dict) -> str:
    """Source-located findings only; package, API and HTTP findings have no file region to invent."""
    rules: dict[str, dict] = {}
    results = []
    for f in bundle["findings"]:
        loc = f["locator"]
        if loc["kind"] != "source":
            continue
        rules.setdefault(f["rule_id"], {
            "id": f["rule_id"],
            "name": f["rule_id"].title().replace("-", ""),
            "shortDescription": {"text": f["title"]},
            "help": {"text": f.get("remediation") or f["title"]},
            "properties": {"tags": ["security"] + ([f["cwe"]] if f.get("cwe") else []),
                           "security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5",
                                                 "low": "3.0", "info": "0.0"}[f["severity"]]},
        })
        region = {"startLine": loc["start_line"], "endLine": loc["end_line"]}
        if loc.get("start_column"):
            region["startColumn"] = loc["start_column"]
        results.append({
            "ruleId": f["rule_id"],
            "ruleIndex": None,
            "level": _SARIF_LEVEL[f["severity"]],
            "message": {"text": f.get("message") or f["title"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": loc["path"], "uriBaseId": "SRCROOT"},
                                                "region": region}}],
            "partialFingerprints": {"webaegis/fp1": f["fingerprint"]},
            "properties": {"webaegisFindingId": f["id"], "confidence": f["confidence"], "state": f["state"]},
        })
    ordered = sorted(rules.values(), key=lambda r: r["id"])
    index = {r["id"]: i for i, r in enumerate(ordered)}
    for res in results:
        res["ruleIndex"] = index[res["ruleId"]]
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "WebAegis", "version": bundle["tool"]["version"],
                                "informationUri": "https://example.invalid/webaegis",
                                "rules": ordered}},
            "originalUriBaseIds": {"SRCROOT": {"description": {"text": "Root of the approved snapshot"}}},
            "properties": {"gateVerdict": bundle["gate"]["verdict"], "runStatus": bundle["run"]["status"],
                           "coverage": bundle["coverage_summary"]},
            "automationDetails": {"id": f"webaegis/{bundle['run']['id']}"},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2) + "\n"


def to_html(bundle: dict) -> str:
    e = html.escape
    run, gate = bundle["run"], bundle["gate"]
    rows = []
    for f in bundle["findings"]:
        status = f["state"] + (" (exception)" if f["suppressed"] else "")
        rows.append(
            f"<tr><td><span class='sev {e(f['severity'])}'>{e(f['severity'])}</span></td><td>{e(f['confidence'])}</td>"
            f"<td><code>{e(f['rule_id'])}</code><br>{e(f['title'])}</td><td><code>{e(f['location'])}</code></td>"
            f"<td>{e(f.get('message') or '')}<br><small>{e(f.get('remediation') or '')}</small></td><td>{e(status)}</td></tr>")
    cov = "".join(
        f"<tr><td>{e(c['adapter'])}</td><td><span class='cov {e(c['state'])}'>{e(c['state'])}</span></td>"
        f"<td>{c['assets']}</td><td>{e('; '.join(c['notes']))}</td></tr>" for c in bundle["coverage_summary"])
    reasons = "".join(f"<li><b>{e(r['verdict'])}</b> {e(r['detail'])}</li>" for r in gate["reasons"]) or "<li>No reasons recorded.</li>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>WebAegis report {e(run['id'])}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>
body{{font:14px/1.45 system-ui,sans-serif;background:#141a22;color:#e6ebf2;margin:0;padding:24px}}
h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:15px;margin:28px 0 8px;color:#f0b44c}}
table{{border-collapse:collapse;width:100%}} td,th{{border-bottom:1px solid #2a3442;padding:6px 8px;text-align:left;vertical-align:top}}
th{{color:#9fb0c4;font-weight:600}} code{{color:#cfe0ff}} small{{color:#9fb0c4}}
.verdict{{display:inline-block;padding:4px 10px;border-radius:4px;font-weight:700;border:1px solid}}
.PASS{{color:#7bd88f}} .CANCELED{{color:#9fb0c4}} .FAIL{{color:#ff7a7a}} .INCOMPLETE{{color:#f0b44c}} .ERROR{{color:#ff7a7a}}
.sev,.cov{{padding:1px 6px;border-radius:3px;font-size:12px;border:1px solid #3a4658}}
.critical,.high{{color:#ff9b9b}} .medium{{color:#f0b44c}} .low,.info{{color:#9fb0c4}}
.complete{{color:#7bd88f}} .partial,.unavailable,.failed{{color:#f0b44c}}
</style></head><body>
<h1>WebAegis assessment report</h1>
<div>Project <b>{e(str(bundle.get('project') or ''))}</b></div>
<div>Run <code>{e(run['id'])}</code> of snapshot <code>{e(run['snapshot_label'])}</code>, profile <code>{e(run['profile'])}</code>,
run status <b>{e(run['status'])}</b></div>
<div>Manifest <code>{e(run['manifest_digest'])}</code></div>
<h2>Gate</h2><div class="verdict {e(gate['verdict'])}">{e(gate['verdict'])}</div>
<div><small>Policy {e(gate['policy_digest'])}</small></div><ul>{reasons}</ul>
<h2>Coverage</h2><p><small>Coverage is reported before findings: no findings in a check that did not run is not a clean result.</small></p>
<table><tr><th>Check</th><th>State</th><th>Files</th><th>Notes</th></tr>{cov}</table>
<h2>Findings ({len(bundle['findings'])})</h2>
<table><tr><th>Severity</th><th>Confidence</th><th>Rule</th><th>Location</th><th>Detail</th><th>Status</th></tr>{''.join(rows)}</table>
<h2>Integrity</h2><p><small>Audit chain head at export: #{e(str((bundle.get('audit_head') or {}).get('seq', '')))}
<code>{e(str((bundle.get('audit_head') or {}).get('hash', '')))}</code></small></p>
<p><small>Generated by WebAegis {e(bundle['tool']['version'])}. Findings are tool observations, not proof of exploitability.
Secret values are never stored or shown.</small></p>
</body></html>
"""


def _atomic_write(path: Path, text: str) -> Path:
    return atomic_write_bytes(path, text.encode("utf-8"))


_CSV_FIELDS = ("id", "severity", "confidence", "adapter", "rule_id", "title", "location", "state", "cwe",
               "exception_expires_at", "fingerprint")


def _csv_cell(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(bundle: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(_CSV_FIELDS)
    for f in bundle["findings"]:
        w.writerow([_csv_cell(f.get(k)) for k in _CSV_FIELDS])
    return buf.getvalue()


def validate_sarif(doc: dict) -> list[str]:
    """Structural checks for the SARIF subset WebAegis writes (no network schema fetch)."""
    problems = []
    if doc.get("version") != "2.1.0":
        problems.append("version must be 2.1.0")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        return problems + ["exactly one run expected"]
    run = runs[0]
    driver = run.get("tool", {}).get("driver", {})
    if not driver.get("name"):
        problems.append("tool.driver.name missing")
    rule_ids = [r.get("id") for r in driver.get("rules", [])]
    if len(rule_ids) != len(set(rule_ids)):
        problems.append("duplicate rule ids")
    for i, res in enumerate(run.get("results", [])):
        if res.get("ruleId") not in rule_ids:
            problems.append(f"result {i} names an undeclared rule")
        elif rule_ids[res.get("ruleIndex", -1)] != res["ruleId"]:
            problems.append(f"result {i} has a wrong ruleIndex")
        if res.get("level") not in ("none", "note", "warning", "error"):
            problems.append(f"result {i} has an invalid level")
        if not res.get("message", {}).get("text"):
            problems.append(f"result {i} has no message")
        for loc in res.get("locations", []):
            region = loc.get("physicalLocation", {}).get("region", {})
            uri = loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
            if region.get("startLine", 0) < 1:
                problems.append(f"result {i} has an invalid startLine")
            if uri.startswith("/") or ".." in uri.split("/"):
                problems.append(f"result {i} has a non-relative uri")
    return problems


FORMATS = ("json", "sarif", "html", "csv", "bundle")
_NAMES = {"json": "evidence.json", "sarif": "findings.sarif", "html": "report.html", "csv": "findings.csv",
          "bundle": "evidence-bundle.zip"}
_FIXED_ZIP_TIME = (2020, 1, 1, 0, 0, 0)


def render(bundle: dict, fmt: str) -> tuple[bytes, str, dict]:
    """Return (bytes, file name, manifest) for one export format."""
    if fmt == "json":
        data = to_json(bundle).encode()
    elif fmt == "sarif":
        data = to_sarif(bundle).encode()
    elif fmt == "html":
        data = to_html(bundle).encode()
    elif fmt == "csv":
        data = to_csv(bundle).encode()
    elif fmt == "bundle":
        return _bundle(bundle)
    else:
        raise ValueError("format must be one of " + ", ".join(FORMATS))
    manifest = {"format": fmt, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    return data, _NAMES[fmt], manifest


def _bundle(bundle: dict) -> tuple[bytes, str, dict]:
    files = {}
    for fmt in ("json", "sarif", "html", "csv"):
        data, name, _ = render(bundle, fmt)
        files[name] = data
    manifest = {"schema_version": "webaegis.bundle/1", "run": bundle["run"]["id"],
                "gate": bundle["gate"]["verdict"], "tool_version": bundle["tool"]["version"],
                "audit_head": bundle.get("audit_head"),
                "files": {n: {"sha256": hashlib.sha256(d).hexdigest(), "size": len(d)} for n, d in sorted(files.items())}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(files.items()) + [("MANIFEST.json", (json.dumps(manifest, indent=2, sort_keys=True)
                                                                       + "\n").encode())]:
            info = zipfile.ZipInfo(name, _FIXED_ZIP_TIME)  # fixed timestamps: same input, same bytes
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    data = buf.getvalue()
    return data, _NAMES["bundle"], {**manifest, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def verify_bundle(path: Path) -> tuple[bool, list[str]]:
    """Check an evidence bundle against its own manifest. Returns (ok, problems)."""
    problems = []
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if "MANIFEST.json" not in names:
                return False, ["MANIFEST.json missing"]
            manifest = json.loads(z.read("MANIFEST.json"))
            listed = manifest.get("files", {})
            for name in sorted(names - {"MANIFEST.json"} - set(listed)):
                problems.append(f"{name} is not listed in the manifest")
            for name, meta in sorted(listed.items()):
                if name not in names:
                    problems.append(f"{name} is missing")
                    continue
                if z.getinfo(name).file_size > 256 * 1024 * 1024:
                    problems.append(f"{name} is too large")
                    continue
                if hashlib.sha256(z.read(name)).hexdigest() != meta.get("sha256"):
                    problems.append(f"{name} does not match its digest")
    except (zipfile.BadZipFile, json.JSONDecodeError, OSError) as exc:
        return False, [f"unreadable bundle: {type(exc).__name__}"]
    return not problems, problems


def write_export(bundle: dict, fmt: str, out: Path) -> Path:
    data, _, _ = render(bundle, fmt)
    return atomic_write_bytes(out, data)
