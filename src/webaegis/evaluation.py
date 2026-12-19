"""The plan's high-risk experiments (E01-E08), runnable offline on the bundled fixtures.

``webaegis evaluate --out docs/benchmarks.md`` runs all eight and writes a Markdown report
with per-rule accuracy and an SVG chart. Every experiment works in a throwaway workspace
under a temporary directory and touches nothing else.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from . import __version__
from .adapters import openapi as openapi_adapter
from .adapters.dependencies import AdvisoryDB, canonical_pypi_name, parse_package_lock
from .adapters.static_rules import scan_javascript, scan_python

EXPECT = re.compile(r"(?:#|//)\s*expect:\s*([A-Z0-9-]+)")


# --- E03: rule accuracy --------------------------------------------------------------------

def rule_accuracy(corpus: Path) -> dict:
    per_rule: dict[str, dict[str, int]] = {}
    for path in sorted(corpus.iterdir()):
        if path.suffix not in (".py", ".js"):
            continue
        text = path.read_text()
        expected = {(i, m.group(1)) for i, line in enumerate(text.splitlines(), 1) for m in EXPECT.finditer(line)}
        scan = scan_python if path.suffix == ".py" else scan_javascript
        got = {(e.locator.start_line, e.rule_id) for e in scan(path.name, text)}
        for _, rule in expected | got:
            per_rule.setdefault(rule, {"tp": 0, "fp": 0, "fn": 0})
        for _, rule in expected & got:
            per_rule[rule]["tp"] += 1
        for _, rule in got - expected:
            per_rule[rule]["fp"] += 1
        for _, rule in expected - got:
            per_rule[rule]["fn"] += 1
    tp = sum(r["tp"] for r in per_rule.values())
    fp = sum(r["fp"] for r in per_rule.values())
    fn = sum(r["fn"] for r in per_rule.values())
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    return {"rules": per_rule, "tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall}


# --- E05: OpenAPI semantics ----------------------------------------------------------------

OPENAPI_CASES = [
    # (name, document, {operation: expected protected?})
    ("global security inherited", {"openapi": "3.1.0", "security": [{"k": []}],
                                   "components": {"securitySchemes": {"k": {"type": "http", "scheme": "bearer"}}},
                                   "paths": {"/a": {"post": {"responses": {"200": {"description": "x"}}}}}},
     {"POST /a": True}),
    ("operation override to empty", {"openapi": "3.1.0", "security": [{"k": []}],
                                     "components": {"securitySchemes": {"k": {"type": "http", "scheme": "bearer"}}},
                                     "paths": {"/a": {"post": {"security": [], "responses": {"200": {"description": "x"}}}}}},
     {"POST /a": False}),
    ("anonymous alternative", {"openapi": "3.1.0",
                               "components": {"securitySchemes": {"k": {"type": "http", "scheme": "bearer"}}},
                               "paths": {"/a": {"get": {"security": [{}, {"k": []}],
                                                        "responses": {"200": {"description": "x"}}}}}},
     {"GET /a": False}),
    ("no security anywhere", {"openapi": "3.0.3",
                              "paths": {"/a": {"delete": {"responses": {"204": {"description": "x"}}}}}},
     {"DELETE /a": False}),
    ("undefined scheme is not protection", {"openapi": "3.1.0", "security": [{"ghost": []}],
                                            "paths": {"/a": {"put": {"responses": {"200": {"description": "x"}}}}}},
     {"PUT /a": False}),
    ("swagger 2 inheritance", {"swagger": "2.0", "security": [{"k": []}],
                               "securityDefinitions": {"k": {"type": "apiKey", "in": "header", "name": "X-Key"}},
                               "paths": {"/a": {"post": {"responses": {"200": {"description": "x"}}}}}},
     {"POST /a": True}),
]


def openapi_semantics() -> dict:
    results, false_protected, mismatches = [], 0, 0
    for name, doc, expected in OPENAPI_CASES:
        _, operations, _ = openapi_adapter.inspect("case.json", doc)
        actual = {o["operation"]: bool(o["protected"]) for o in operations}
        for op, want in expected.items():
            got = actual.get(op)
            if got is True and want is False:
                false_protected += 1
            if got != want:
                mismatches += 1
        results.append({"case": name, "expected": expected, "actual": {k: actual.get(k) for k in expected}})
    return {"cases": results, "false_protected": false_protected, "mismatches": mismatches}


# --- helpers -------------------------------------------------------------------------------

def _workspace(tmp: Path, fixtures: Path):
    from .workspace import Workspace
    fx = tmp / "fixtures"
    shutil.copytree(fixtures, fx)
    ws = Workspace.init(tmp / "ws", fx / "advisories" / "demo-advisories.json", isolation="inline")
    ws.approve_scope(fx, "evaluator", "evaluation", 1, project="eval", fixture_profile="ledger-local-fixture")
    return ws, fx


def _run(ws, path: Path, profile: str = "default") -> str:
    return ws.analyze(ws.snapshot(path, actor="evaluator", project="eval"), profile, actor="evaluator")


# --- experiments ---------------------------------------------------------------------------

def e01_isolation(tmp: Path, fixtures: Path) -> dict:
    import socket

    from .jobs import run_in_subprocess
    from .snapshot import build_snapshot
    manifest = build_snapshot(fixtures / "sample-app-fixed", tmp / "e01")
    base = {"adapter": "static", "staging": str(tmp / "e01"), "assets": [a.__dict__ for a in manifest.assets],
            "ctx": {}}

    def failed_reason(out) -> str:
        cov = (out.result or {}).get("coverage") or [{}]
        return str(cov[0].get("reason", ""))

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.5)
    port = listener.getsockname()[1]
    checks = {}
    os.environ["WEBAEGIS_TEST_HOOKS"] = "1"
    os.environ["WEBAEGIS_E01_HOST_MARKER"] = "inert"
    try:
        out = run_in_subprocess({**base, "test_behavior": f"network:{port}"}, timeout=20)
        try:
            listener.accept()[0].close()
            reached = True
        except OSError:
            reached = False
        checks["network connection blocked"] = not reached and "adapter-error" in failed_reason(out)
        out = run_in_subprocess({**base, "test_behavior": "env:WEBAEGIS_E01_HOST_MARKER"}, timeout=20)
        checks["host environment not inherited"] = out.status == "ok" and "adapter-error" not in failed_reason(out)
        checks["hung worker killed on timeout"] = run_in_subprocess(
            {**base, "test_behavior": "hang"}, timeout=1.5).status == "timeout"
        checks["output flood capped"] = run_in_subprocess(
            {**base, "test_behavior": "flood"}, timeout=20).status in ("output-too-large", "bad-output")
        checks["crash contained"] = run_in_subprocess(
            {**base, "test_behavior": "crash"}, timeout=20).status == "crashed"
        checks["cancel stops worker"] = run_in_subprocess(
            {**base, "test_behavior": "hang"}, timeout=20, should_cancel=lambda: True).status == "canceled"
    finally:
        os.environ.pop("WEBAEGIS_TEST_HOOKS", None)
        os.environ.pop("WEBAEGIS_E01_HOST_MARKER", None)
        listener.close()
    return {"passed": all(checks.values()), "checks": checks,
            "summary": f"{sum(checks.values())}/{len(checks)} boundary probes held"}


PLANTED = ["wa-demo-3kq9Zr7Lm2Xv8Pt4Yw6Bn1Hc5Jd0Fs", "Inert-Demo-Pass-42", "wa-demo-ledger-7Qm2Vx9Lr4Tz8Kp1Nc6Hb3Js5Wd0Fy",
           "inert-demo-db-pass"]


def e02_redaction(tmp: Path, fixtures: Path) -> dict:
    from .backup import create_backup
    ws, fx = _workspace(tmp / "e02", fixtures)
    runs = [_run(ws, fx / name) for name in ("sample-app", "ledger-api")]
    blobs = []
    for rid in runs:
        for fmt in ("json", "sarif", "html", "csv"):
            blobs.append(ws.export(rid, fmt, tmp / "e02" / f"{rid}.{fmt}").read_bytes())
        blobs.append(json.dumps(ws.findings(rid), default=str).encode())
        blobs.append(json.dumps([ws.get_finding(f["id"]) for f in ws.findings(rid)], default=str).encode())
    create_backup(ws, tmp / "e02" / "backup")
    ws.store.db.execute("PRAGMA wal_checkpoint(FULL)")
    db_dump = "\n".join(ws.store.db.iterdump()).encode()
    blobs += [db_dump, (tmp / "e02" / "backup" / "webaegis.db").read_bytes()]
    leaks = [m for m in PLANTED if any(m.encode() in b for b in blobs)]
    ws.close()
    return {"passed": not leaks, "leaks": leaks,
            "summary": f"{len(PLANTED)} planted markers, {len(blobs)} outputs searched, {len(leaks)} leaks"}


def e03_accuracy(fixtures: Path) -> dict:
    acc = rule_accuracy(fixtures / "rule-corpus")
    return {"passed": acc["fp"] == 0 and acc["fn"] == 0, **acc,
            "summary": f"{len(acc['rules'])} rules, precision {acc['precision']:.2f}, recall {acc['recall']:.2f}"}


def e04_advisories(fixtures: Path) -> dict:
    db = AdvisoryDB.load(fixtures / "advisories" / "demo-advisories.json")
    cases = [("npm", "@demo/templatr", "2.1.0", True), ("npm", "@demo/templatr", "2.3.0", False),
             ("npm", "@demo/ledger-sdk", "3.0.1", True), ("npm", "@demo/ledger-sdk", "3.2.0", False),
             ("PyPI", "demo-yamlparse", "1.3.9", True), ("PyPI", "Demo_YamlParse", "1.3.9", True),
             ("PyPI", "demo-yamlparse", "1.4.0", False), ("npm", "express", "4.19.2", False)]
    wrong = []
    for eco, name, version, vulnerable in cases:
        key = canonical_pypi_name(name) if eco == "PyPI" else name
        hit = bool(db.match(eco, key, version))
        if hit != vulnerable:
            wrong.append(f"{eco}:{name}@{version}")
    inventory, _ = parse_package_lock((fixtures / "ledger-api" / "package-lock.json").read_text())
    names = sorted(name for name, _ in inventory)
    exact_inventory = names == ["@demo/deepmerge", "@demo/ledger-sdk", "express"]
    return {"passed": not wrong and exact_inventory, "wrong": wrong, "inventory": names,
            "summary": f"{len(cases) - len(wrong)}/{len(cases)} version/alias cases right, inventory "
                       f"{'exact' if exact_inventory else 'WRONG'}"}


def e05_openapi() -> dict:
    res = openapi_semantics()
    return {"passed": res["false_protected"] == 0 and res["mismatches"] == 0, **res,
            "summary": f"{len(res['cases'])} cases, {res['false_protected']} false 'protected', "
                       f"{res['mismatches']} mismatches"}


def e06_identity(tmp: Path, fixtures: Path) -> dict:
    ws, fx = _workspace(tmp / "e06", fixtures)
    base = _run(ws, fx / "sample-app")
    server = fx / "sample-app" / "app" / "server.py"
    server.write_text("# shifted by a comment\n\n" + server.read_text())
    shifted = _run(ws, fx / "sample-app")
    same_ids = {f["id"] for f in ws.findings(base)} == {f["id"] for f in ws.findings(shifted)}
    cmp = ws.compare(base, shifted)
    no_false_new = not cmp["new"] and not cmp["candidate_resolved"]
    twins = fx / "twins"
    twins.mkdir()
    (twins / "a.py").write_text("eval(x)\nprint('between')\neval(x)\n")
    ws.approve_scope(fx, "evaluator", "identity checks in a second project", 1, project="other")
    twin_run = ws.analyze(ws.snapshot(twins, actor="evaluator", project="other"), "source-only")
    twin_ids = [f["id"] for f in ws.findings(twin_run) if f["rule_id"] == "PY-EVAL"]
    distinct = len(twin_ids) == 2 and len(set(twin_ids)) == 2
    other = ws.analyze(ws.snapshot(fx / "sample-app", actor="evaluator", project="other"))
    separate = not ({f["id"] for f in ws.findings(base)} & {f["id"] for f in ws.findings(other)})
    ws.close()
    checks = {"line shift keeps identity": same_ids, "shift is not new/resolved": no_false_new,
              "two identical lines stay two findings": distinct, "projects never share findings": separate}
    return {"passed": all(checks.values()), "checks": checks,
            "summary": f"{sum(checks.values())}/{len(checks)} identity checks held"}


def e07_gate_consistency(tmp: Path, fixtures: Path) -> dict:
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from fastapi.testclient import TestClient

    from .api import create_app
    from .cli import main as cli_main
    ws, fx = _workspace(tmp / "e07", fixtures)
    ws.accounts.create_user("eval", "reviewer", "evaluation-only-pass", actor="evaluator")
    rid = _run(ws, fx / "sample-app")
    lib = ws.gate(rid)
    ws.close()
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = cli_main(["--workspace", str(tmp / "e07" / "ws"), "gate", rid, "--json"])
    cli = json.loads(buf.getvalue())
    app = create_app(tmp / "e07" / "ws", start_coordinator=False)
    c = TestClient(app)
    tok = c.post("/api/v1/auth/login", json={"username": "eval", "password": "evaluation-only-pass"}).json()
    api = c.post("/api/v1/gates", json={"run_id": rid}, headers={"X-CSRF-Token": tok["csrf_token"]}).json()
    app.state.shutdown()
    same = (lib.verdict == cli["verdict"] == api["verdict"] and lib.exit_code == code == api["exit_code"]
            and lib.reasons == cli["reasons"] == api["reasons"])
    return {"passed": same, "verdict": lib.verdict,
            "summary": f"library, CLI and API all said {lib.verdict} with identical reasons" if same
            else "verdicts or reasons differ"}


def e08_recovery(tmp: Path, fixtures: Path) -> dict:
    from .backup import create_backup, restore_backup
    from .jobs import reconcile
    from .workspace import Workspace
    ws, fx = _workspace(tmp / "e08", fixtures)
    rid = _run(ws, fx / "sample-app")
    before = sorted(f["id"] for f in ws.findings(rid))
    # Simulate a coordinator killed mid-run: a RUNNING run with an expired lease.
    sid = ws.snapshot(fx / "sample-app-fixed", actor="evaluator", project="eval")
    stuck = ws.queue_run(sid)
    with ws.store.transaction() as db:
        db.execute("UPDATE run SET status='RUNNING', started_at='2000-01-01T00:00:00+00:00' WHERE id=?", (stuck,))
        db.execute("INSERT INTO attempt(id, run_id, adapter, attempt_no, status, lease_token, lease_until, isolation, "
                   "started_at) VALUES ('att_e08', ?, 'static', 1, 'running', 'lse_e08', "
                   "'2000-01-01T00:00:00+00:00', 'inline', '2000-01-01T00:00:00+00:00')", (stuck,))
    requeued = reconcile(ws)
    ws.execute_run(stuck)
    recovered = ws.get_run(stuck)["status"] in ("COMPLETE", "PARTIAL")
    # Interrupted export: a half-written file at the target must never be accepted.
    from .export import verify_bundle
    partial = tmp / "e08" / "partial.zip"
    good = ws.export(rid, "bundle", tmp / "e08" / "bundle.zip")
    partial.write_bytes(good.read_bytes()[: len(good.read_bytes()) // 2])
    partial_rejected = not verify_bundle(partial)[0] and verify_bundle(good)[0]
    create_backup(ws, tmp / "e08" / "backup")
    ws.close()
    restore_backup(tmp / "e08" / "backup", tmp / "e08" / "restored")
    restored = Workspace(tmp / "e08" / "restored")
    after = sorted(f["id"] for f in restored.findings(rid))
    dupes = restored.store.one("SELECT COUNT(*) n FROM (SELECT project_id, fingerprint FROM finding "
                               "GROUP BY 1, 2 HAVING COUNT(*) > 1)")["n"]
    chain_ok = restored.store.verify_audit()[0]
    restored.close()
    checks = {"interrupted run recovered": bool(requeued) and recovered,
              "partial export rejected": partial_rejected,
              "no evidence lost in restore": before == after, "no duplicate findings": dupes == 0,
              "audit chain intact after restore": chain_ok}
    return {"passed": all(checks.values()), "checks": checks,
            "summary": f"{sum(checks.values())}/{len(checks)} recovery checks held"}


TITLES = {"E01": "Worker isolation", "E02": "Secret redaction", "E03": "Static rule accuracy",
          "E04": "Advisory matching", "E05": "OpenAPI auth semantics", "E06": "Finding identity",
          "E07": "Gate consistency (library, CLI, API)", "E08": "Recovery and restore"}


def run_all(fixtures: Path, out: Path | None = None) -> dict:
    fixtures = Path(fixtures).resolve()
    tmp = Path(tempfile.mkdtemp(prefix="webaegis-eval-"))
    try:
        results = {
            "E01": e01_isolation(tmp, fixtures),
            "E02": e02_redaction(tmp, fixtures),
            "E03": e03_accuracy(fixtures),
            "E04": e04_advisories(fixtures),
            "E05": e05_openapi(),
            "E06": e06_identity(tmp, fixtures),
            "E07": e07_gate_consistency(tmp, fixtures),
            "E08": e08_recovery(tmp, fixtures),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for k, v in results.items():
        v["title"] = TITLES[k]
    report = {"tool_version": __version__, "experiments": results,
              "passed": all(v["passed"] for v in results.values())}
    if out:
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(markdown(report))
        (out.parent / "rule-accuracy.svg").write_text(accuracy_svg(results["E03"]["rules"]))
    return report


def markdown(report: dict) -> str:
    lines = ["# Evaluation results", "",
             f"Generated by `webaegis evaluate` (WebAegis {report['tool_version']}) on the bundled fixtures. "
             "Every experiment runs offline in a throwaway workspace.", "",
             "| Experiment | Result | Summary |", "|---|---|---|"]
    for key, exp in report["experiments"].items():
        lines.append(f"| {key} {exp['title']} | {'PASS' if exp['passed'] else 'FAIL'} | {exp['summary']} |")
    lines += ["", "## E03 rule accuracy", "", "![Per-rule accuracy](rule-accuracy.svg)", "",
              "| Rule | TP | FP | FN |", "|---|---|---|---|"]
    for rule, r in sorted(report["experiments"]["E03"]["rules"].items()):
        lines.append(f"| {rule} | {r['tp']} | {r['fp']} | {r['fn']} |")
    for key in ("E01", "E06", "E08"):
        lines += ["", f"## {key} {report['experiments'][key]['title']}", ""]
        for name, ok in report["experiments"][key]["checks"].items():
            lines.append(f"- {'PASS' if ok else 'FAIL'}: {name}")
    lines += ["", "## E05 OpenAPI cases", "", "| Case | Expected protected | Got |", "|---|---|---|"]
    for case in report["experiments"]["E05"]["cases"]:
        for op, want in case["expected"].items():
            lines.append(f"| {case['case']} ({op}) | {want} | {case['actual'][op]} |")
    return "\n".join(lines) + "\n"


def accuracy_svg(rules: dict) -> str:
    """A small horizontal bar chart: true positives per rule, with any misses in red."""
    items = sorted(rules.items())
    row, left, width = 18, 230, 260
    height = 40 + row * len(items)
    most = max([r["tp"] + r["fn"] + r["fp"] for _, r in items] + [1])
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{left + width + 60}" height="{height}" '
             f'font-family="system-ui, sans-serif" font-size="11">',
             '<rect width="100%" height="100%" fill="#0f172a"/>',
             '<text x="12" y="20" fill="#e2e8f0" font-size="13" font-weight="600">Static rule accuracy '
             '(labeled corpus)</text>']
    for i, (rule, r) in enumerate(items):
        y = 32 + i * row
        tp_w = width * r["tp"] / most
        bad_w = width * (r["fp"] + r["fn"]) / most
        parts.append(f'<text x="12" y="{y + 11}" fill="#cbd5e1">{rule}</text>')
        parts.append(f'<rect x="{left}" y="{y + 2}" width="{tp_w:.1f}" height="11" rx="2" fill="#34d399"/>')
        if bad_w:
            parts.append(f'<rect x="{left + tp_w:.1f}" y="{y + 2}" width="{bad_w:.1f}" height="11" rx="2" '
                         'fill="#f87171"/>')
        parts.append(f'<text x="{left + tp_w + bad_w + 6:.1f}" y="{y + 11}" fill="#94a3b8">'
                     f'{r["tp"]} TP / {r["fp"]} FP / {r["fn"]} FN</text>')
    parts.append("</svg>")
    return "\n".join(parts) + "\n"
