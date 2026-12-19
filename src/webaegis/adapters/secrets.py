"""Secret detection with strict redaction (plan capability C006).

The full plan pins Gitleaks. This beta uses a small built-in detector with the same
safety contract: matched values are discarded immediately. Only the rule, the relative
file, the line and a non-sensitive hint (such as the variable name) leave this module.
Credentials are never validated against any provider, and secret values are never
hashed for identity.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from ..contract import AdapterResult, Coverage, Evidence, SourceLocator
from ..snapshot import SnapshotView

NAME = "secrets"
VERSION = "1.0.0"

SCANNED_LANGUAGES = ("python", "javascript", "typescript", "json", "yaml", "dotenv", "toml", "ini", "text", "html", "other")

_NAME_HINT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
_PLACEHOLDERS = re.compile(r"(?i)^(changeme|change_me|example|placeholder|dummy|test|xxx+|\*+|<.*>|\$\{.*\}|%\(.*\)s|your[-_ ].*)$")

DETECTORS = [
    # (rule id, title, severity, confidence, regex, group holding the secret, group holding a safe hint)
    ("SECRET-PRIVATE-KEY", "Private key block", "critical", "high",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), 0, None),
    ("SECRET-AWS-ACCESS-KEY-ID", "Cloud access key ID", "high", "high",
     re.compile(r"(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])"), 1, None),
    ("SECRET-URL-CREDENTIALS", "Password embedded in a URL", "high", "high",
     re.compile(r"\b([a-z][a-z0-9+.-]{1,20})://[^\s:/@'\"]+:([^\s@'\"/]{4,})@[^\s'\"]+", re.I), 2, 1),
    ("SECRET-GENERIC-ASSIGNMENT", "Hard-coded secret", "high", "medium",
     re.compile(r"""(?i)\b([A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|private[_-]?key)[A-Za-z0-9_.-]*)"""
                r"""\s*["']?\s*[:=]\s*["']([^"'\s]{12,})["']"""), 2, 1),
]

ENTROPY_THRESHOLD = 3.3


def shannon_entropy(value: str) -> float:
    counts = Counter(value)
    total = len(value)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def _hint(match: re.Match, group: int | None) -> str:
    if group is None:
        return ""
    raw = match.group(group) or ""
    m = _NAME_HINT.fullmatch(raw)
    return m.group(0) if m else ""


def scan_text(path: str, text: str) -> list[Evidence]:
    found: list[Evidence] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > 4000:
            continue
        for rule_id, title, severity, confidence, pattern, secret_group, hint_group in DETECTORS:
            for m in pattern.finditer(line):
                value = m.group(secret_group)
                if rule_id == "SECRET-GENERIC-ASSIGNMENT":
                    if _PLACEHOLDERS.match(value) or shannon_entropy(value) < ENTROPY_THRESHOLD:
                        continue
                hint = _hint(m, hint_group)
                where = f" assigned to {hint}" if rule_id == "SECRET-GENERIC-ASSIGNMENT" and hint else ""
                scheme = f" ({hint} URL)" if rule_id == "SECRET-URL-CREDENTIALS" and hint else ""
                found.append(Evidence(
                    adapter=NAME,
                    adapter_version=VERSION,
                    rule_id=rule_id,
                    title=title,
                    message=f"Possible secret{where}{scheme}. Value redacted; it was not stored or validated.",
                    severity=severity,
                    confidence=confidence,
                    cwe="CWE-798",
                    locator=SourceLocator(path=path, start_line=lineno, end_line=lineno),
                    meta={
                        "remediation": "Remove the value from source, rotate it through its owner, and load it "
                                       "from the environment or a secret manager.",
                        "hint": hint,
                    },
                ))
                del value  # the matched value goes no further
    return found


def run(view: SnapshotView, ctx: dict) -> AdapterResult:
    result = AdapterResult(adapter=NAME, adapter_version=VERSION)
    for asset in sorted(view.by_language(*SCANNED_LANGUAGES), key=lambda a: a.path):
        try:
            result.evidence.extend(scan_text(asset.path, view.read_text(asset.path)))
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="scanned"))
        except Exception:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="failed", reason="adapter-error"))
    return result
