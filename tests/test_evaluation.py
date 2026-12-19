"""The plan's experiments E01-E08 all pass and write a report with a chart."""

from webaegis.evaluation import run_all


def test_all_experiments_pass(tmp_path, fixtures_copy):
    report = run_all(fixtures_copy, tmp_path / "out" / "benchmarks.md")
    failed = {k: v["summary"] for k, v in report["experiments"].items() if not v["passed"]}
    assert not failed
    assert set(report["experiments"]) == {f"E0{i}" for i in range(1, 9)}
    md = (tmp_path / "out" / "benchmarks.md").read_text()
    assert "E08" in md and "PASS" in md
    assert (tmp_path / "out" / "rule-accuracy.svg").read_text().startswith("<svg")
