from webaegis.policy import GateInput, evaluate

POLICY = {"required_adapters": ["static"], "fail_on_severity": "high"}
COV_OK = [{"adapter": "static", "asset": "a.py", "state": "scanned", "reason": ""}]
HIGH = {"id": "fnd_1", "rule_id": "PY-EVAL", "severity": "high", "confidence": "high", "location": "a.py:1"}


def test_priority_error_incomplete_fail_pass():
    assert evaluate(POLICY, GateInput("COMPLETE", ["static"], COV_OK, [])).verdict == "PASS"
    assert evaluate(POLICY, GateInput("COMPLETE", ["static"], COV_OK, [HIGH])).verdict == "FAIL"
    partial = [{"adapter": "static", "asset": "a.py", "state": "failed", "reason": "parse-error"}]
    r = evaluate(POLICY, GateInput("PARTIAL", ["static"], partial, [HIGH]))
    assert r.verdict == "INCOMPLETE" and r.exit_code == 2
    assert {x["verdict"] for x in r.reasons} == {"INCOMPLETE", "FAIL"}  # violations kept
    assert evaluate(POLICY, GateInput("FAILED", ["static"], partial, [])).verdict == "ERROR"


def test_zero_findings_with_missing_required_check_is_incomplete():
    r = evaluate(POLICY, GateInput("COMPLETE", ["secrets"], [], []))
    assert r.verdict == "INCOMPLETE"


def test_suppressed_and_low_findings_do_not_fail():
    low = {**HIGH, "id": "fnd_2", "severity": "low"}
    sup = {**HIGH, "suppressed": True}
    assert evaluate(POLICY, GateInput("COMPLETE", ["static"], COV_OK, [low, sup])).verdict == "PASS"


def test_evaluation_is_deterministic():
    gi = GateInput("COMPLETE", ["static"], COV_OK, [HIGH, {**HIGH, "id": "fnd_0"}])
    a, b = evaluate(POLICY, gi), evaluate(POLICY, gi)
    assert (a.verdict, a.reasons) == (b.verdict, b.reasons)
