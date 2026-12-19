"""ZAP passive-report import: allowlist, provenance and redaction."""

import json

import pytest

from conftest import FIXTURES  # noqa: F401  (documents where the fixture lives)


@pytest.fixture
def ledger(tmp_path, fixtures_copy):
    from webaegis.workspace import Workspace
    w = Workspace.init(tmp_path / ".wa", fixtures_copy / "advisories" / "demo-advisories.json")
    w.approve_scope(fixtures_copy, "tester", "passive tests", 1, project="ledger",
                    fixture_profile="ledger-local-fixture")
    yield w, fixtures_copy / "ledger-api"
    w.close()


def _passive(w, path, profile="contract"):
    rid = w.analyze(w.snapshot(path, project="ledger"), profile)
    return rid, [f for f in w.findings(rid) if f["adapter"] == "passive"], \
        [c for c in w.coverage(rid) if c["adapter"] == "passive"]


def test_passive_alerts_are_imported_with_provenance(ledger):
    w, path = ledger
    _, findings, cov = _passive(w, path)
    rules = {f["rule_id"] for f in findings}
    assert {"ZAP-10038", "ZAP-10037", "ZAP-10010", "ZAP-10024"} <= rules
    assert all(f["meta"].get("provenance") == "verified" for f in findings if "meta" in f)


def test_active_rule_alerts_are_dropped_and_coverage_partial(ledger):
    w, path = ledger
    _, findings, cov = _passive(w, path)
    assert "ZAP-40018" not in {f["rule_id"] for f in findings}
    assert cov[0]["state"] == "partial" and "non-passive" in cov[0]["reason"]


def test_false_positive_confidence_is_dropped(ledger):
    w, path = ledger
    _, findings, _ = _passive(w, path)
    assert "ZAP-10021" not in {f["rule_id"] for f in findings}


def test_attack_strings_and_query_values_are_not_kept(ledger):
    w, path = ledger
    rid, _, _ = _passive(w, path)
    blob = json.dumps([w.get_finding(f["id"]) for f in w.findings(rid)])
    assert "OR '1'='1" not in blob and "api_key=" not in blob and "account=1" not in blob


def test_missing_provenance_lowers_confidence(ledger):
    w, path = ledger
    (path / "reports" / "staging.provenance.json").unlink()
    _, findings, cov = _passive(w, path)
    assert findings and all(f["confidence"] == "low" for f in findings)
    assert "unverified provenance" in cov[0]["reason"]


def test_provenance_for_another_fixture_is_not_trusted(ledger):
    w, path = ledger
    prov = path / "reports" / "staging.provenance.json"
    data = json.loads(prov.read_text())
    data["fixture_profile"] = "someone-elses-fixture"
    prov.write_text(json.dumps(data))
    _, findings, cov = _passive(w, path)
    assert all(f["confidence"] == "low" for f in findings)


def test_undrained_queue_is_partial(ledger):
    w, path = ledger
    prov = path / "reports" / "staging.provenance.json"
    data = json.loads(prov.read_text())
    data["passive_queue_drained"] = False
    prov.write_text(json.dumps(data))
    report = path / "reports" / "staging.zap.json"
    rep = json.loads(report.read_text())
    rep["site"][0]["alerts"] = [a for a in rep["site"][0]["alerts"] if a["pluginid"] != "40018"]
    report.write_text(json.dumps(rep))
    _, _, cov = _passive(w, path)
    assert cov[0]["state"] == "partial" and "not drained" in cov[0]["reason"]


def test_unparseable_report_fails_coverage(ledger):
    w, path = ledger
    (path / "reports" / "staging.zap.json").write_text("{not json")
    _, findings, cov = _passive(w, path)
    assert not findings and cov[0]["state"] == "failed"


def test_paths_map_to_openapi_operations(ledger):
    w, path = ledger
    _, findings, _ = _passive(w, path)
    entries = [f for f in findings if f["rule_id"] == "ZAP-10024"]
    assert entries and entries[0]["meta"].get("operation") == "GET /entries"


def test_clean_report_gives_complete_coverage(tmp_path, fixtures_copy):
    from webaegis.workspace import Workspace
    w = Workspace.init(tmp_path / ".wb", fixtures_copy / "advisories" / "demo-advisories.json")
    w.approve_scope(fixtures_copy, "tester", "t", 1, project="ledger", fixture_profile="ledger-local-fixture")
    rid = w.analyze(w.snapshot(fixtures_copy / "ledger-api-fixed", project="ledger"), "contract")
    cov = [c for c in w.coverage(rid) if c["adapter"] == "passive"]
    assert cov[0]["state"] == "scanned"
    w.close()
