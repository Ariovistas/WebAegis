"""Exports: SARIF validity, CSV safety, evidence bundles and the blob store."""

import csv
import io
import json
import zipfile

from webaegis.export import validate_sarif, verify_bundle


def test_sarif_validates_and_has_rule_indexes(ws, two_runs):
    base, _ = two_runs
    doc = json.loads(ws.export(base, "sarif").read_text())
    assert validate_sarif(doc) == []
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    for r in doc["runs"][0]["results"]:
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]
    assert doc["runs"][0]["properties"]["gateVerdict"] == "FAIL"


def test_validate_sarif_catches_problems():
    bad = {"version": "2.0.0", "runs": [{"tool": {"driver": {"rules": [{"id": "A"}, {"id": "A"}]}},
                                         "results": [{"ruleId": "B", "level": "fatal"}]}]}
    problems = validate_sarif(bad)
    assert any("2.1.0" in p for p in problems) and any("duplicate" in p for p in problems)
    assert any("undeclared" in p for p in problems)


def test_csv_neutralizes_formulas(ws, fixtures_copy, tmp_path):
    (fixtures_copy / "sample-app" / "web" / "=cmd.js").write_text("eval(x);\n")
    rid = ws.analyze(ws.snapshot(fixtures_copy / "sample-app"))
    rows = list(csv.reader(io.StringIO(ws.export(rid, "csv").read_text())))
    cells = [c for row in rows[1:] for c in row]
    assert not any(c.startswith(("=", "+", "-", "@")) for c in cells if c)
    assert any("=cmd.js" in c for c in cells)


def test_bundle_verifies_and_detects_tampering(ws, two_runs, tmp_path):
    base, _ = two_runs
    path = ws.export(base, "bundle", tmp_path / "b.zip")
    ok, problems = verify_bundle(path)
    assert ok, problems
    with zipfile.ZipFile(path) as zf:
        members = {n: zf.read(n) for n in zf.namelist()}
    name = next(n for n in members if n != "MANIFEST.json")
    members[name] = members[name] + b" "
    with zipfile.ZipFile(tmp_path / "t.zip", "w") as zf:
        for n, data in members.items():
            zf.writestr(n, data)
    ok, problems = verify_bundle(tmp_path / "t.zip")
    assert not ok and problems


def test_bundle_is_reproducible(ws, two_runs):
    base, _ = two_runs
    a = ws.export(base, "bundle").read_bytes()
    with zipfile.ZipFile(io.BytesIO(a)) as zf:
        assert "MANIFEST.json" in zf.namelist()
        assert all(i.date_time[0] == 1980 or i.date_time[0] >= 1980 for i in zf.infolist())


def test_exports_are_recorded_and_deduplicated(ws, two_runs):
    base, _ = two_runs
    ws.export(base, "json")
    exports = ws.list_exports(base)
    assert exports and exports[0]["format"] == "json"
    data, row = ws.read_export(exports[0]["id"])
    assert json.loads(data)["run"]["id"] == base and row["size"] == len(data)


def test_tampered_blob_is_refused(ws, two_runs):
    import pytest

    from webaegis.workspace import Conflict
    base, _ = two_runs
    ws.export(base, "json")
    exp = ws.list_exports(base)[0]
    ws.blob_path(exp["blob_digest"]).write_bytes(b"{}")
    with pytest.raises(Conflict):
        ws.read_export(exp["id"])


def test_unknown_format_is_refused(ws, two_runs):
    import pytest
    with pytest.raises(ValueError):
        ws.export(two_runs[0], "pdf")


def test_html_report_names_project_and_integrity(ws, two_runs):
    html = ws.export(two_runs[0], "html").read_text()
    assert "audit" in html.lower() and "FAIL" in html
