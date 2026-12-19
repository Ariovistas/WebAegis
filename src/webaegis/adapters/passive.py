"""Passive analysis report import (plan capability C009).

Imports ZAP passive-scan results that someone produced against an *isolated* fixture and
saved into the snapshot as ``*.zap.json`` (ZAP's "traditional JSON" report). WebAegis
never runs ZAP, never crawls, never sends traffic: it only reads the saved report.

Rules of the import:

* Only alerts from rules on the passive allowlist below are imported. Alerts from active
  or unknown rules are dropped and the asset is marked *partial*, so a report that mixes
  in active results can never count as complete passive coverage.
* A sidecar ``<name>.provenance.json`` must state the tool, ``mode: passive`` and the
  administrator-defined fixture profile. Without it the alerts are imported as external
  observations with low confidence and the coverage is *partial* ("unverified provenance").
* If the provenance says the passive queue was not drained, coverage is *partial*.
* Instance evidence strings, attack strings, query strings and parameter values are
  discarded. Only the method, the URL path and a header-like parameter name are kept.
* The native ZAP rule id is preserved, and paths are mapped to operations of any
  OpenAPI document in the same snapshot when a template matches.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from ..contract import AdapterResult, Coverage, Evidence, HttpLocator
from ..snapshot import SnapshotView

NAME = "passive"
VERSION = "1.0.0"
MAX_ALERTS = 2_000
MAX_INSTANCES = 50

# ZAP passive scan rule ids that may be imported, with WebAegis severity caps and CWE.
PASSIVE_RULES = {
    "10010": ("Cookie without HttpOnly", "CWE-1004"),
    "10011": ("Cookie without Secure", "CWE-614"),
    "10015": ("Cache-control directives", "CWE-525"),
    "10017": ("Cross-domain script inclusion", "CWE-829"),
    "10019": ("Content-Type header missing", "CWE-345"),
    "10020": ("Anti-clickjacking header missing", "CWE-1021"),
    "10021": ("X-Content-Type-Options missing", "CWE-693"),
    "10023": ("Debug error messages disclosed", "CWE-1295"),
    "10024": ("Sensitive information in URL", "CWE-598"),
    "10027": ("Suspicious comments", "CWE-615"),
    "10035": ("Strict-Transport-Security header", "CWE-319"),
    "10036": ("Server header leaks version", "CWE-200"),
    "10037": ("X-Powered-By leaks information", "CWE-200"),
    "10038": ("Content Security Policy not set", "CWE-693"),
    "10054": ("Cookie without SameSite", "CWE-1275"),
    "10055": ("Content Security Policy weakness", "CWE-693"),
    "10062": ("Personal information disclosed", "CWE-359"),
    "10063": ("Permissions Policy not set", "CWE-693"),
    "10096": ("Timestamp disclosure", "CWE-200"),
    "10098": ("Cross-domain misconfiguration", "CWE-264"),
    "10105": ("Weak authentication method", "CWE-287"),
    "10202": ("Absence of anti-CSRF tokens", "CWE-352"),
    "90022": ("Application error disclosure", "CWE-200"),
    "90033": ("Loosely scoped cookie", "CWE-565"),
}
_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}
_CONF = {"1": "low", "2": "medium", "3": "high", "4": "high"}
_HEADERISH = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
_SAFE_PATH = re.compile(r"[^A-Za-z0-9/._~{}:@!$&'()*+,;=-]")


def _clean_path(uri: str) -> str:
    try:
        path = urlsplit(str(uri)).path or "/"
    except ValueError:
        return "/"
    return _SAFE_PATH.sub("", path)[:200] or "/"


def _operation_templates(view: SnapshotView) -> list[tuple[re.Pattern, str, set[str]]]:
    from .openapi import load_document  # local import: openapi is optional context here

    templates = []
    for asset in view.by_language("yaml", "json"):
        if asset.path.endswith((".zap.json", "package-lock.json", "package.json", ".provenance.json")):
            continue
        try:
            text = view.read_text(asset.path)
            if "openapi" not in text[:2000]:
                continue
            doc = load_document(asset.path, text)
        except Exception:
            continue
        for route, item in ((doc or {}).get("paths") or {}).items():
            if not isinstance(item, dict):
                continue
            pattern = "^" + re.sub(r"\\\{[^/]+?\\\}", "[^/]+", re.escape(str(route))) + "/?$"
            templates.append((re.compile(pattern), str(route), {m.upper() for m in item}))
    return templates


def _provenance(view: SnapshotView, report_path: str, expected_profile: str | None = None) -> dict | None:
    side = report_path[: -len(".zap.json")] + ".provenance.json"
    if side not in view.assets:
        return None
    try:
        data = json.loads(view.read_text(side))
    except Exception:
        return None
    if not isinstance(data, dict) or data.get("webaegis_provenance") != 1:
        return None
    if data.get("mode") != "passive" or not data.get("fixture_profile") or data.get("tool") != "ZAP":
        return None
    if expected_profile and data.get("fixture_profile") != expected_profile:
        return None  # produced against some other fixture than the one the scope names
    return data


def import_report(path: str, report: dict, provenance: dict | None, templates) -> tuple[list[Evidence], dict]:
    stats = {"alerts": 0, "imported": 0, "dropped_not_passive": 0, "dropped_false_positive": 0}
    found: list[Evidence] = []
    tool_version = str(report.get("@version", "unknown"))[:20]
    alerts = [a for site in (report.get("site") or []) if isinstance(site, dict)
              for a in (site.get("alerts") or []) if isinstance(a, dict)]
    if len(alerts) > MAX_ALERTS:
        raise ValueError("report has too many alerts")
    for alert in alerts:
        stats["alerts"] += 1
        plugin = str(alert.get("pluginid", "")).strip()
        if plugin not in PASSIVE_RULES:
            stats["dropped_not_passive"] += 1
            continue
        conf_code = str(alert.get("confidence", "2"))
        if conf_code == "0":
            stats["dropped_false_positive"] += 1
            continue
        title, cwe = PASSIVE_RULES[plugin]
        severity = _RISK.get(str(alert.get("riskcode", "1")), "low")
        confidence = _CONF.get(conf_code, "medium") if provenance else "low"
        for inst in (alert.get("instances") or [])[:MAX_INSTANCES]:
            if not isinstance(inst, dict):
                continue
            method = str(inst.get("method", "GET")).upper()[:10]
            method = method if method.isalpha() else "GET"
            rel = _clean_path(inst.get("uri", "/"))
            param = str(inst.get("param", ""))
            header = param.lower() if _HEADERISH.match(param) else None
            operation = next((f"{method} {route}" for rx, route, methods in templates
                              if rx.match(rel) and method in methods), None)
            meta = {"native_rule_id": plugin, "tool": "ZAP", "tool_version": tool_version,
                    "provenance": "verified" if provenance else "unverified",
                    "remediation": "Review the observed response in the isolated fixture and fix the header or "
                                   "behavior the rule describes."}
            if operation:
                meta["operation"] = operation
            if provenance:
                meta["fixture_profile"] = str(provenance.get("fixture_profile"))[:64]
            found.append(Evidence(
                adapter=NAME, adapter_version=VERSION, rule_id=f"ZAP-{plugin}", title=title,
                message=f"ZAP passive rule {plugin} observed this on {method} {rel}"
                        + ("" if provenance else " (report provenance not verified)") + ".",
                severity=severity, confidence=confidence, cwe=cwe,
                locator=HttpLocator(recording=path, exchange=f"{method} {rel}", header=header), meta=meta,
            ))
            stats["imported"] += 1
    return found, stats


def run(view: SnapshotView, ctx: dict) -> AdapterResult:
    result = AdapterResult(adapter=NAME, adapter_version=VERSION)
    reports = sorted(view.by_language("zap-report"), key=lambda a: a.path)
    templates = _operation_templates(view) if reports else []
    for asset in reports:
        try:
            report = json.loads(view.read_text(asset.path))
            if not isinstance(report, dict) or "site" not in report:
                raise ValueError("not a ZAP traditional JSON report")
            provenance = _provenance(view, asset.path, ctx.get("fixture_profile"))
            evidence, stats = import_report(asset.path, report, provenance, templates)
        except Exception:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="failed", reason="unparseable-report"))
            continue
        result.evidence.extend(evidence)
        notes = []
        if not provenance:
            notes.append("unverified provenance; imported as external observations")
        elif provenance.get("passive_queue_drained") is False:
            notes.append("passive queue was not drained; observations are incomplete")
        if stats["dropped_not_passive"]:
            notes.append(f"{stats['dropped_not_passive']} alerts from non-passive or unknown rules not imported")
        state = "partial" if notes else "scanned"
        reason = "; ".join(notes) if notes else f"{stats['imported']} passive observations"
        result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state=state, reason=reason[:300]))
    return result
