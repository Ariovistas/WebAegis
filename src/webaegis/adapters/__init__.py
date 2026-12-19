"""Built-in offline adapters. Each one reads a verified snapshot and returns sanitized evidence."""

from . import dependencies, headers, openapi, passive, secrets, static_rules

ADAPTERS = {
    static_rules.NAME: static_rules,
    secrets.NAME: secrets,
    dependencies.NAME: dependencies,
    openapi.NAME: openapi,
    headers.NAME: headers,
    passive.NAME: passive,
}

# Analysis profiles: which adapters a run plans to execute.
PROFILES = {
    "default": ["static", "secrets", "dependencies", "openapi", "headers", "passive"],
    "source-only": ["static", "secrets"],
    "supply-chain": ["dependencies", "secrets"],
    "contract": ["openapi", "headers", "passive"],
}

PROFILE_DESCRIPTIONS = {
    "default": "Every built-in check: source, secrets, dependencies, API contract, recorded headers, passive reports",
    "source-only": "Python/JS static rules and secret detection only",
    "supply-chain": "Lockfiles against the offline advisory snapshot, plus secret detection",
    "contract": "OpenAPI declarations, recorded HTTP headers and imported passive reports",
}


def rule_catalog() -> list[dict]:
    """Every built-in rule with its metadata, for docs, the UI and the SARIF driver."""
    out = []
    for rule in static_rules.RULES.values():
        out.append({"adapter": "static", "id": rule.id, "title": rule.title, "severity": rule.severity,
                    "confidence": rule.confidence, "cwe": rule.cwe, "asvs": rule.asvs, "owasp": rule.owasp,
                    "language": rule.language, "remediation": rule.remediation})
    for rid, title, severity, confidence, *_ in secrets.DETECTORS:
        out.append({"adapter": "secrets", "id": rid, "title": title, "severity": severity, "confidence": confidence,
                    "cwe": "CWE-798", "asvs": "V2.10.4", "owasp": "A07", "language": "any",
                    "remediation": "Remove the value, rotate it through its owner, load it from the environment."})
    for rid, (title, severity, confidence, cwe, remediation, api) in openapi.RULES.items():
        out.append({"adapter": "openapi", "id": rid, "title": title, "severity": severity, "confidence": confidence,
                    "cwe": cwe, "asvs": None, "owasp": api and f"API:2023 {api}", "language": "openapi",
                    "remediation": remediation})
    for rid, (title, severity, confidence, cwe, remediation) in headers.RULES.items():
        out.append({"adapter": "headers", "id": rid, "title": title, "severity": severity, "confidence": confidence,
                    "cwe": cwe, "asvs": headers.ASVS.get(rid), "owasp": "A05", "language": "http",
                    "remediation": remediation})
    for pid, (title, cwe) in passive.PASSIVE_RULES.items():
        out.append({"adapter": "passive", "id": f"ZAP-{pid}", "title": title, "severity": "from report",
                    "confidence": "from report", "cwe": cwe, "asvs": None, "owasp": None, "language": "zap",
                    "remediation": "Fix the header or behavior the ZAP rule describes."})
    out.append({"adapter": "dependencies", "id": "<advisory id>", "title": "Known affected package version",
                "severity": "from advisory", "confidence": "high", "cwe": "from advisory", "asvs": "V14.2.1",
                "owasp": "A06", "language": "lockfiles", "remediation": "Upgrade to a fixed version."})
    return out
