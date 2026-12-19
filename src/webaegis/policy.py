"""Policy gate: a pure evaluator with reproducible verdicts (plan capability C014).

Verdict priority is ERROR > INCOMPLETE > FAIL > PASS. Every reason is kept, even when a
higher-priority verdict wins, so a CI log shows the violations behind an INCOMPLETE run.
Unknown never turns into PASS.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .contract import CONFIDENCE_ORDER, SEVERITY_ORDER, canonical_json, sha256_text

EXIT_CODES = {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2, "ERROR": 3, "CANCELED": 4}

DEFAULT_POLICY = {
    "version": 1,
    "fail_on_severity": "high",
    "min_confidence": "medium",
    "required_adapters": ["static", "secrets", "dependencies", "openapi", "headers"],
    "max_advisory_age_days": None,
    # Only findings that are new relative to a baseline run block the gate. Needs a baseline;
    # without one the gate is INCOMPLETE rather than silently checking everything or nothing.
    "new_findings_only": False,
    # Exact rule ids that never block, each with a reason. No wildcards: a pattern that
    # quietly matches next month's new rule is how gates rot.
    "ignore_rules": [],
}
_RULE_ID = __import__("re").compile(r"^[A-Z0-9][A-Z0-9._-]{1,63}$")


def validate_policy(policy: dict) -> dict:
    merged = {**DEFAULT_POLICY, **policy}
    if merged["fail_on_severity"] not in SEVERITY_ORDER:
        raise ValueError("fail_on_severity must be one of " + ", ".join(SEVERITY_ORDER))
    if merged["min_confidence"] not in CONFIDENCE_ORDER:
        raise ValueError("min_confidence must be one of " + ", ".join(CONFIDENCE_ORDER))
    if not isinstance(merged["required_adapters"], list) or not all(isinstance(a, str) for a in merged["required_adapters"]):
        raise ValueError("required_adapters must be a list of check names")
    unknown = set(merged) - set(DEFAULT_POLICY)
    if unknown:
        raise ValueError("unknown policy keys: " + ", ".join(sorted(unknown)))
    age = merged["max_advisory_age_days"]
    if age is not None and (not isinstance(age, (int, float)) or isinstance(age, bool) or age < 0):
        raise ValueError("max_advisory_age_days must be a non-negative number or null")
    if not isinstance(merged["new_findings_only"], bool):
        raise ValueError("new_findings_only must be true or false")
    rules = merged["ignore_rules"]
    if not isinstance(rules, list):
        raise ValueError("ignore_rules must be a list")
    for item in rules:
        if not isinstance(item, dict) or set(item) != {"rule", "reason"}:
            raise ValueError("each ignore_rules entry needs exactly 'rule' and 'reason'")
        if not isinstance(item["rule"], str) or not _RULE_ID.match(item["rule"]):
            raise ValueError(f"ignore_rules: '{item.get('rule')}' is not an exact rule id (wildcards are not allowed)")
        if not str(item["reason"]).strip():
            raise ValueError(f"ignore_rules: {item['rule']} needs a reason")
    return merged


def policy_digest(policy: dict) -> str:
    return sha256_text(canonical_json(validate_policy(policy)))


@dataclass
class GateInput:
    run_status: str
    planned_adapters: list[str]
    coverage: list[dict]                 # {adapter, asset, state, reason}
    findings: list[dict]                 # {id, rule_id, severity, confidence, title, suppressed, location}
    advisory_age_days: float | None = None
    evaluated_at: datetime | None = None
    baseline_fingerprints: set[str] | None = None  # set when a baseline run was given


@dataclass
class GateResult:
    verdict: str
    reasons: list[dict] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.verdict]


def evaluate(policy: dict, gi: GateInput) -> GateResult:
    policy = validate_policy(policy)
    reasons: list[dict] = []
    error = incomplete = fail = False

    if gi.run_status == "CANCELED":
        return GateResult("CANCELED", [{"verdict": "CANCELED", "code": "run-canceled",
                                        "detail": "the run was canceled before it finished"}])
    if gi.run_status in ("FAILED", "QUEUED", "RUNNING"):
        error = True
        reasons.append({"verdict": "ERROR", "code": "run-not-usable", "detail": f"run status is {gi.run_status}"})

    for adapter in policy["required_adapters"]:
        if adapter not in gi.planned_adapters:
            incomplete = True
            reasons.append({"verdict": "INCOMPLETE", "code": "required-check-not-planned",
                            "detail": f"required check '{adapter}' is not in the run's profile"})
            continue
        rows = [c for c in gi.coverage if c["adapter"] == adapter]
        bad = [c for c in rows if c["state"] in ("partial", "failed", "unavailable")]
        if not rows or all(c["state"] == "skipped" for c in rows):
            incomplete = True
            reasons.append({"verdict": "INCOMPLETE", "code": "required-check-had-no-input",
                            "detail": f"required check '{adapter}' found nothing it could analyze"})
        for c in bad:
            incomplete = True
            reasons.append({"verdict": "INCOMPLETE", "code": f"coverage-{c['state']}",
                            "detail": f"{adapter}: {c['asset']} is {c['state']} ({c['reason'] or 'no reason given'})"})

    limit = policy["max_advisory_age_days"]
    if limit is not None and "dependencies" in gi.planned_adapters:
        if gi.advisory_age_days is None or gi.advisory_age_days > limit:
            incomplete = True
            reasons.append({"verdict": "INCOMPLETE", "code": "advisory-data-stale",
                            "detail": f"advisory snapshot is older than {limit} days or has no date"})

    if policy["new_findings_only"] and gi.baseline_fingerprints is None:
        incomplete = True
        reasons.append({"verdict": "INCOMPLETE", "code": "baseline-missing",
                        "detail": "policy checks only new findings but no compatible baseline run was given"})
    ignored = {item["rule"]: item["reason"] for item in policy["ignore_rules"]}
    threshold = SEVERITY_ORDER[policy["fail_on_severity"]]
    min_conf = CONFIDENCE_ORDER[policy["min_confidence"]]
    for f in sorted(gi.findings, key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["id"])):
        if SEVERITY_ORDER[f["severity"]] < threshold or CONFIDENCE_ORDER[f["confidence"]] < min_conf:
            continue
        if f["rule_id"] in ignored:
            reasons.append({"verdict": "PASS", "code": "rule-ignored-by-policy", "finding": f["id"],
                            "detail": f"{f['rule_id']} is ignored by policy: {ignored[f['rule_id']]}"})
            continue
        if policy["new_findings_only"] and gi.baseline_fingerprints is not None \
                and f.get("fingerprint") in gi.baseline_fingerprints:
            reasons.append({"verdict": "PASS", "code": "present-in-baseline", "finding": f["id"],
                            "detail": f"{f['rule_id']} at {f['location']} already existed in the baseline"})
            continue
        if f.get("suppressed"):
            reasons.append({"verdict": "PASS", "code": "suppressed-by-exception", "finding": f["id"],
                            "detail": f"{f['rule_id']} at {f['location']} has an unexpired exception"})
            continue
        fail = True
        reasons.append({"verdict": "FAIL", "code": "finding-over-threshold", "finding": f["id"],
                        "detail": f"{f['severity']} {f['rule_id']} at {f['location']}"})

    verdict = "ERROR" if error else "INCOMPLETE" if incomplete else "FAIL" if fail else "PASS"
    return GateResult(verdict, reasons)
