"""Every static rule fires on its labeled positive and stays quiet on the benign corpus."""

from pathlib import Path

import pytest

from webaegis.adapters.openapi import inspect
from webaegis.adapters.static_rules import RULES, scan_javascript, scan_python
from webaegis.evaluation import EXPECT, OPENAPI_CASES, rule_accuracy

CORPUS = Path(__file__).resolve().parent.parent / "fixtures" / "rule-corpus"


def _scan(path: Path):
    scan = scan_python if path.suffix == ".py" else scan_javascript
    return scan(path.name, path.read_text())


def _expected():
    out = []
    for path in sorted(CORPUS.glob("*_insecure.*")):
        for i, line in enumerate(path.read_text().splitlines(), 1):
            for m in EXPECT.finditer(line):
                out.append((path.name, i, m.group(1)))
    return out


EXPECTED = _expected()


@pytest.mark.parametrize("rule_id", sorted({r for _, _, r in EXPECTED}))
def test_rule_fires_on_labeled_lines(rule_id):
    for name, line, rule in EXPECTED:
        if rule != rule_id:
            continue
        got = {(e.locator.start_line, e.rule_id) for e in _scan(CORPUS / name)}
        assert (line, rule) in got, f"{rule} missed at {name}:{line}"


def test_every_static_rule_has_a_labeled_positive():
    labeled = {r for _, _, r in EXPECTED}
    assert {r.id if hasattr(r, "id") else r for r in RULES} <= labeled


@pytest.mark.parametrize("name", ["python_benign.py", "js_benign.js"])
def test_benign_corpus_is_silent(name):
    assert [(e.rule_id, e.locator.start_line) for e in _scan(CORPUS / name)] == []


def test_corpus_accuracy_is_perfect():
    acc = rule_accuracy(CORPUS)
    assert acc["fp"] == 0 and acc["fn"] == 0 and acc["tp"] == len(EXPECTED)


@pytest.mark.parametrize("name,doc,expected", OPENAPI_CASES, ids=[c[0] for c in OPENAPI_CASES])
def test_openapi_security_semantics(name, doc, expected):
    _, operations, _ = inspect("case.json", doc)
    actual = {o["operation"]: bool(o["protected"]) for o in operations}
    for op, want in expected.items():
        assert actual[op] is want
