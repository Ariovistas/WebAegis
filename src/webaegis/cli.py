"""``webaegis`` command line.

Exit codes follow the plan: 0 PASS (or success), 1 policy violation, 2 incomplete
coverage, 3 invalid input or internal failure, 4 canceled. Results go to stdout; errors
to stderr. Every command works offline.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import sys
import tempfile
from datetime import UTC
from pathlib import Path

from . import __version__
from .auth import ROLES, AuthError
from .backup import (
    BackupError,
    apply_retention,
    create_backup,
    read_last_checkpoint,
    restore_backup,
    verify_backup,
    write_checkpoint,
)
from .contract import SEVERITY_ORDER
from .policy import DEFAULT_POLICY, EXIT_CODES
from .review import STATES, ReviewError
from .snapshot import SnapshotError
from .store import SchemaError
from .workspace import CapacityError, Conflict, NotFound, Workspace

REPO_ROOT = Path(__file__).resolve().parents[2]

# Obviously fake passwords for the throwaway demo workspace only.
DEMO_USERS = (("ada", "admin", "demo-admin-password"), ("rex", "reviewer", "demo-reviewer-password"),
              ("oli", "operator", "demo-operator-password"))


def _home(args) -> Path:
    return Path(args.workspace or os.environ.get("WEBAEGIS_HOME") or ".webaegis")


def _open(args) -> Workspace:
    return Workspace(_home(args))


def _actor(args) -> str:
    return getattr(args, "by", None) or os.environ.get("WEBAEGIS_ACTOR") or "local"


def _policy(path: str | None, ws: Workspace | None = None) -> dict | None:
    if path:
        return json.loads(Path(path).read_text())
    if ws is not None:
        return None  # the workspace's current policy revision
    default = Path("webaegis-policy.json")
    return json.loads(default.read_text()) if default.exists() else dict(DEFAULT_POLICY)


def _out(data) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, default=str))


def _short(digest: str | None) -> str:
    return (digest or "")[:19] + "..." if digest else "-"


def _read_password(args) -> str:
    env = getattr(args, "password_env", None)
    if env:
        value = os.environ.get(env)
        if not value:
            raise ValueError(f"environment variable {env} is empty")
        return value
    if sys.stdin.isatty():
        first = getpass.getpass("Password (min 10 characters): ")
        if getpass.getpass("Repeat: ") != first:
            raise ValueError("passwords do not match")
        return first
    return sys.stdin.readline().rstrip("\n")


def print_coverage(summary: list[dict]) -> None:
    for c in summary:
        notes = f"  ({'; '.join(c['notes'])})" if c["notes"] else ""
        print(f"    {c['adapter']:<13} {c['state']:<11} {c['assets']} file(s){notes}")


def print_findings(findings: list[dict], limit: int | None = None) -> None:
    shown = findings if limit is None else findings[:limit]
    for f in shown:
        tag = f["state"] + (", exception" if f["suppressed"] else "")
        print(f"    {f['severity']:<8} {f['rule_id']:<26} {f['location']}  [{f['id']}, {tag}]")
    if limit is not None and len(findings) > limit:
        print(f"    ... and {len(findings) - limit} more (webaegis findings <run>)")


def severity_line(findings: list[dict]) -> str:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    parts = [f"{counts[s]} {s}" for s in sorted(counts, key=lambda s: -SEVERITY_ORDER[s])]
    return ", ".join(parts) or "none"


def print_gate(result) -> None:
    print(f"  GATE: {result.verdict} (exit {result.exit_code})")
    for r in result.reasons:
        if r["verdict"] != "PASS" or r["code"] in ("suppressed-by-exception", "rule-ignored-by-policy",
                                                   "present-in-baseline"):
            print(f"    - [{r['verdict']}] {r['detail']}")


def print_comparison(c: dict) -> None:
    state = "comparable" if c["compatible"] else "NOT comparable (" + ", ".join(c["problems"]) + ")"
    print(f"  Comparison {c['id']}: {state}")
    print(f"    candidate-resolved {len(c['candidate_resolved'])}, persistent {len(c['persistent'])}, "
          f"new {len(c['new'])}, indeterminate {len(c['indeterminate'])}")
    for label in ("persistent", "new", "indeterminate"):
        for fid in c[label]:
            d = c["details"][fid]
            why = f" - {c['indeterminate_reasons'][fid]}" if label == "indeterminate" else ""
            print(f"    {label:<13} {d['severity']:<8} {d['rule_id']:<26} {d['location']}{why}")


# --- setup ---------------------------------------------------------------------------------

def cmd_init(args) -> int:
    config = {}
    if args.source_root:
        config["source_roots"] = args.source_root
    if args.isolation:
        config["isolation"] = args.isolation
    ws = Workspace.init(_home(args), Path(args.advisories) if args.advisories else None, **config)
    print(f"Workspace ready at {ws.home} (schema v{ws.store.schema_version})")
    print(f"Advisory snapshot: {ws.config['advisories'] or 'not set (dependency checks will be incomplete)'}")
    if not ws.accounts.list_users():
        print("Next: create an admin with 'webaegis user add <name> --role admin' before 'webaegis serve'.")
    return 0


def cmd_project(args) -> int:
    ws = _open(args)
    if args.project_cmd == "create":
        pid = ws.create_project(args.name, actor=_actor(args), description=args.description or "")
        print(f"Created project {args.name} ({pid})")
    else:
        for p in ws.list_projects():
            print(f"{p['id']}  {p['name']:<20} runs={p.get('runs', 0)}  {p.get('description') or ''}")
    return 0


def cmd_user(args) -> int:
    ws = _open(args)
    if args.user_cmd == "add":
        user = ws.accounts.create_user(args.username, args.role, _read_password(args), actor=_actor(args))
        print(f"Created {user['role']} {user['username']}")
    elif args.user_cmd == "passwd":
        ws.accounts.set_password(args.username, _read_password(args), actor=_actor(args))
        print(f"Password changed for {args.username}; their sessions were ended")
    elif args.user_cmd == "disable":
        ws.accounts.disable_user(args.username, actor=_actor(args))
        print(f"Disabled {args.username}")
    else:
        for u in ws.accounts.list_users():
            state = "disabled" if u.get("disabled_at") else "active"
            print(f"{u['username']:<16} {u['role']:<9} {state}")
    return 0


def cmd_scope(args) -> int:
    ws = _open(args)
    if args.scope_cmd == "approve":
        sid = ws.approve_scope(Path(args.path), _actor(args), args.purpose, args.days, project=args.project,
                               fixture_profile=args.fixture_profile)
        print(f"Approved scope {sid} for {Path(args.path).resolve().name}/ ({args.days} days)")
    elif args.scope_cmd == "revoke":
        affected = ws.revoke_scope(args.scope_id, _actor(args))
        print(f"Revoked {args.scope_id}" + (f"; canceled/flagged runs: {', '.join(affected)}" if affected else ""))
    else:
        for r in ws.list_scopes(args.project):
            state = "revoked" if r["revoked_at"] else f"expires {r['expires_at']}"
            print(f"{r['id']}  [{r['project_id']}] {r['root']}  by {r['approved_by']}  "
                  f"{state}  ({r['purpose']})")
    return 0


def cmd_advisories(args) -> int:
    from .adapters.dependencies import import_advisories
    ws = _open(args)
    path, count, digest = import_advisories(Path(args.source), ws.home / "advisories", args.generated_at)
    ws.set_advisories(path)
    with ws.store.transaction():
        ws.store.audit(_actor(args), "advisories.import", path.name, {"records": count, "digest": digest})
    print(f"Imported {count} advisories into {path} ({_short(digest)})")
    return 0


# --- analysis ------------------------------------------------------------------------------

def cmd_snapshot(args) -> int:
    ws = _open(args)
    sid = ws.snapshot(Path(args.path), actor=_actor(args), label=args.label, project=args.project)
    snap = ws.get_snapshot(sid)
    if args.json:
        _out({k: v for k, v in snap.items() if k != "staging"})
    else:
        print(f"{sid}  {snap['files']} files, {len(snap['excluded'])} excluded, manifest {snap['manifest_digest']}")
    return 0


def cmd_analyze(args) -> int:
    ws = _open(args)
    rid = ws.analyze(args.snapshot_id, args.profile, actor=_actor(args))
    run = ws.get_run(rid)
    if args.json:
        _out(run)
        return 0
    print(f"{rid}  status {run['status']}  findings: {severity_line(ws.findings(rid))}")
    print_coverage(ws.coverage_summary(rid))
    return 0


def cmd_cancel(args) -> int:
    ws = _open(args)
    print(f"{args.run_id}: {ws.cancel_run(args.run_id, _actor(args))}")
    return 0


def cmd_runs(args) -> int:
    ws = _open(args)
    for r in ws.list_runs(args.project):
        print(f"{r['id']}  {r['status']:<9} {r['snapshot_label']:<20} profile={r['profile']}  {r['created_at']}")
    return 0


def cmd_status(args) -> int:
    ws = _open(args)
    run = ws.get_run(args.run_id)
    if args.json:
        _out({**run, "coverage": ws.coverage_summary(args.run_id), "progress": ws.run_progress(args.run_id)})
        return 0
    reason = f" ({run['status_reason']})" if run.get("status_reason") else ""
    print(f"{run['id']}  {run['status']}{reason}  snapshot {run['snapshot_label']} ({_short(run['manifest_digest'])})")
    print_coverage(ws.coverage_summary(args.run_id))
    return 0


def cmd_coverage(args) -> int:
    ws = _open(args)
    rows = ws.coverage(args.run_id)
    if args.json:
        _out(rows)
    else:
        for r in rows:
            print(f"{r['adapter']:<13} {r['state']:<11} {r['asset']}  {r['reason']}")
    return 0


def cmd_findings(args) -> int:
    ws = _open(args)
    findings = ws.findings(args.run_id, severity=args.severity, state=args.state, adapter=args.adapter,
                           rule=args.rule, q=args.q)
    if args.json:
        _out(findings)
    else:
        print(f"{len(findings)} findings: {severity_line(findings)}")
        print_findings(findings)
    return 0


def cmd_show(args) -> int:
    _out(_open(args).get_finding(args.finding_id))
    return 0


def cmd_review(args) -> int:
    ws = _open(args)
    f = ws.decide(args.finding_id, args.state, actor=_actor(args), role=args.role, reason=args.reason,
                  expires_at=args.expires, expected_revision=args.revision, comparison_id=args.comparison)
    until = f" until {f['exception_expires_at']}" if f["exception_expires_at"] else ""
    print(f"{f['id']} is now {f['state']} (revision {f['revision']}){until}")
    return 0


def cmd_exceptions(args) -> int:
    ws = _open(args)
    rows = ws.exceptions(args.project)
    if args.json:
        _out(rows)
        return 0
    for f in rows:
        status = "EXPIRED" if f["expired"] else f"{f['days_left']} days left"
        print(f"{f['id']}  {f['state']:<15} {f['rule_id']:<26} {status}")
    print(f"{len(rows)} active or expired exceptions")
    return 0


def cmd_compare(args) -> int:
    ws = _open(args)
    c = ws.compare(args.baseline, args.candidate, actor=_actor(args))
    if args.json:
        _out(c)
    else:
        print_comparison(c)
    return 0


def cmd_gate(args) -> int:
    ws = _open(args)
    result = ws.gate(args.run_id, _policy(args.policy, ws), actor=_actor(args), baseline_run=args.baseline)
    if args.json:
        _out({"verdict": result.verdict, "exit_code": result.exit_code, "reasons": result.reasons})
    else:
        print_gate(result)
    return result.exit_code


def cmd_policy(args) -> int:
    ws = _open(args)
    if args.policy_cmd == "set":
        rev = ws.save_policy(json.loads(Path(args.file).read_text()), actor=_actor(args))
        print(f"Saved policy revision {rev}")
    elif args.policy_cmd == "history":
        for r in ws.policy_revisions():
            print(f"{r['id']}  {r['created_at']}  by {r['created_by']}  {_short(r['digest'])}")
    else:
        rev, pol = ws.current_policy()
        _out({"revision": rev, "policy": pol})
    return 0


def cmd_export(args) -> int:
    ws = _open(args)
    path = ws.export(args.run_id, args.format, Path(args.out) if args.out else None, _policy(args.policy, ws),
                     actor=_actor(args))
    print(f"Wrote {path}")
    return 0


def cmd_verify_export(args) -> int:
    from .export import validate_sarif, verify_bundle
    path = Path(args.path)
    if path.suffix == ".zip":
        ok, problems = verify_bundle(path)
    else:
        problems = validate_sarif(json.loads(path.read_text()))
        ok = not problems
    print(f"{path.name}: {'valid' if ok else 'INVALID'}")
    for p in problems:
        print(f"  - {p}")
    return 0 if ok else 3


def cmd_rules(args) -> int:
    from .adapters import rule_catalog
    rules = [r for r in rule_catalog() if not args.adapter or r["adapter"] == args.adapter]
    if args.json:
        _out(rules)
        return 0
    for r in rules:
        print(f"{r['adapter']:<12} {r['id']:<30} {r['severity']:<8} {r.get('cwe') or '-':<9} {r['title']}")
    print(f"{len(rules)} rules")
    return 0


# --- operations ----------------------------------------------------------------------------

def cmd_audit(args) -> int:
    ws = _open(args)
    if args.audit_cmd == "checkpoint":
        rec = write_checkpoint(ws, Path(args.file), actor=_actor(args))
        print(f"Checkpoint at event {rec['seq']} ({_short(rec['hash'])}) appended to {args.file}")
        return 0
    if args.audit_cmd == "log":
        for e in ws.audit_events(limit=args.limit):
            print(f"{e['seq']:>5} {e['ts']}  {e['actor']:<10} {e['action']:<24} {e['entity']}")
        return 0
    checkpoint = read_last_checkpoint(Path(args.checkpoint)) if args.checkpoint else None
    ok, n, bad = ws.store.verify_audit(checkpoint)
    print(f"Audit chain {'intact' if ok else 'BROKEN at event ' + str(bad)} ({n} events"
          + (f", checked against checkpoint at event {checkpoint['seq']}" if checkpoint else "") + ")")
    return 0 if ok else 3


def cmd_backup(args) -> int:
    if args.backup_cmd == "create":
        m = create_backup(_open(args), Path(args.dest), actor=_actor(args))
        print(f"Backup written to {args.dest}: {len(m['files'])} files, audit head event {m['audit_head']['seq']}")
        return 0
    if args.backup_cmd == "verify":
        ok, problems, _ = verify_backup(Path(args.src))
        print(f"Backup {'verified' if ok else 'FAILED verification'}")
        for p in problems:
            print(f"  - {p}")
        return 0 if ok else 3
    info = restore_backup(Path(args.src), Path(args.dest))
    print(f"Restored into {args.dest} ({info['events']} audit events, schema v{info['schema_version']}). "
          "Staged source copies are not part of backups; re-snapshot to re-run.")
    return 0


def cmd_retention(args) -> int:
    ws = _open(args)
    purged = apply_retention(ws, args.days, actor=_actor(args))
    print(f"Purged staged files for {len(purged)} snapshot(s)" + (f": {', '.join(purged)}" if purged else ""))
    return 0


def cmd_doctor(args) -> int:
    from .jobs import reconcile
    problems = []
    home = _home(args)
    print(f"WebAegis {__version__}, Python {sys.version.split()[0]}")
    try:
        ws = Workspace(home)
    except NotFound as exc:
        print(f"  workspace: {exc}")
        return 3
    print(f"  workspace: {ws.home} (schema v{ws.store.schema_version}, isolation {ws.config['isolation']})")
    adv = ws.config.get("advisories")
    if not adv or not Path(adv).exists():
        problems.append("no advisory snapshot; dependency coverage will be incomplete")
    ok, n, bad = ws.store.verify_audit()
    if not ok:
        problems.append(f"audit chain broken at event {bad}")
    if not [u for u in ws.accounts.list_users() if u["role"] == "admin" and not u.get("disabled_at")]:
        problems.append("no active admin user; the web UI cannot be administered")
    requeued = reconcile(ws)
    if requeued:
        print(f"  recovered {len(requeued)} interrupted run(s)")
    print(f"  audit: {n} events, {'intact' if ok else 'BROKEN'}")
    for p in problems:
        print(f"  ! {p}")
    print("OK" if not problems else f"{len(problems)} problem(s)")
    return 0 if not problems else 2


def cmd_ci(args) -> int:
    """One shot for CI: snapshot a directory, analyze it, gate it and write SARIF.

    The directory must already be inside an approved scope, unless --approve-as names who
    approves it for this run (recorded in the audit log)."""
    home = _home(args)
    ws = Workspace(home) if (home / "webaegis.db").exists() else Workspace.init(
        home, Path(args.advisories) if args.advisories else None)
    target = Path(args.path)
    try:
        sid = ws.snapshot(target, actor=_actor(args), project=args.project)
    except SnapshotError:
        if not args.approve_as:
            raise
        ws.approve_scope(target, args.approve_as, "CI analysis", 1, project=args.project)
        sid = ws.snapshot(target, actor=_actor(args), project=args.project)
    rid = ws.analyze(sid, args.profile, actor=_actor(args))
    result = ws.gate(rid, _policy(args.policy, ws), actor=_actor(args), baseline_run=args.baseline)
    print(f"run {rid}: {ws.get_run(rid)['status']}, findings: {severity_line(ws.findings(rid))}")
    print_gate(result)
    if args.sarif:
        ws.export(rid, "sarif", Path(args.sarif), _policy(args.policy, ws), actor=_actor(args))
        print(f"SARIF written to {args.sarif}")
    return result.exit_code


def cmd_evaluate(args) -> int:
    from .evaluation import run_all
    report = run_all(Path(args.fixtures) if args.fixtures else REPO_ROOT / "fixtures",
                     Path(args.out) if args.out else None)
    for name, exp in report["experiments"].items():
        print(f"  {name:<4} {exp['title']:<44} {'PASS' if exp['passed'] else 'FAIL'}  {exp['summary']}")
    if args.out:
        print(f"Wrote {args.out}")
    return 0 if report["passed"] else 1


# --- demo ----------------------------------------------------------------------------------

def cmd_demo(args) -> int:
    fixtures = Path(args.fixtures) if args.fixtures else REPO_ROOT / "fixtures"
    if not (fixtures / "sample-app").is_dir():
        print("Could not find fixtures/sample-app; pass --fixtures PATH", file=sys.stderr)
        return 3
    home = Path(args.workspace) if args.workspace else Path(tempfile.mkdtemp(prefix="webaegis-demo-")) / ".webaegis"
    if home.exists() and args.workspace:
        if not (home / "webaegis.db").exists() and any(home.iterdir()):
            print(f"{home} exists and is not a WebAegis workspace; refusing to delete it", file=sys.stderr)
            return 3
        shutil.rmtree(home)
    ws = Workspace.init(home, fixtures / "advisories" / "demo-advisories.json",
                        isolation=os.environ.get("WEBAEGIS_ISOLATION", "subprocess"))
    for name, role, password in DEMO_USERS:
        ws.accounts.create_user(name, role, password, actor="demo")
    policy_file = fixtures.parent / "webaegis-policy.json"
    ws.save_policy(json.loads(policy_file.read_text()) if policy_file.exists() else dict(DEFAULT_POLICY), "ada")

    print(f"WebAegis {__version__} demo (workspace {home})\n")
    print("Demo users (throwaway passwords for this demo workspace only):")
    for name, role, password in DEMO_USERS:
        print(f"  {name:<4} {role:<9} {password}")
    print()
    ws.create_project("shopfront", "ada", "Python + JS web shop (fixture)")
    ws.create_project("ledger", "ada", "Node ledger service (fixture)")
    for folder, project, profile in (("sample-app", "shopfront", None), ("sample-app-fixed", "shopfront", None),
                                     ("ledger-api", "ledger", "ledger-local-fixture"),
                                     ("ledger-api-fixed", "ledger", "ledger-local-fixture")):
        ws.approve_scope(fixtures / folder, "ada", "bundled demo fixture", 7, project=project,
                         fixture_profile=profile)
    print("Scopes approved for the bundled fixtures only. Nothing outside them can be snapshotted.\n")

    def one(label: str, project: str, folder: str, profile: str = "default", limit: int | None = 6):
        sid = ws.snapshot(fixtures / folder, actor="oli", project=project)
        snap = ws.get_snapshot(sid)
        rid = ws.analyze(sid, profile, actor="oli")
        run = ws.get_run(rid)
        findings = ws.findings(rid)
        print(f"== [{project}] {label}: {folder} (profile {profile})")
        print(f"  snapshot {sid}: {snap['files']} files, manifest {_short(snap['manifest_digest'])}")
        print(f"  run {rid}: status {run['status']}")
        print("  coverage")
        print_coverage(ws.coverage_summary(rid))
        print(f"  findings: {len(findings)} ({severity_line(findings)})")
        if limit:
            print_findings(findings, limit)
        result = ws.gate(rid, actor="oli")
        print_gate(result)
        print()
        return rid, result

    verdicts = {}
    base, verdicts["shop-base"] = one("Baseline", "shopfront", "sample-app")
    fixed, verdicts["shop-fixed"] = one("After fixes", "shopfront", "sample-app-fixed")
    print("== [shopfront] Remediation check: baseline vs after fixes")
    comp = ws.compare(base, fixed, actor="rex")
    print_comparison(comp)
    if comp["candidate_resolved"]:
        fid = max(comp["candidate_resolved"], key=lambda i: SEVERITY_ORDER[comp["details"][i]["severity"]])
        ws.decide(fid, "fix_proposed", actor="oli", role="operator", reason="Fixed in sample-app-fixed")
        f = ws.decide(fid, "verified_resolved", actor="rex", role="reviewer",
                      reason="Comparison shows it is gone after the fix", comparison_id=comp["id"])
        print(f"  Reviewer rex verified {fid} ({f['rule_id']}) as resolved using comparison {comp['id']}")
    print()
    _, verdicts["shop-source-only"] = one("Same code, source-only profile", "shopfront", "sample-app-fixed",
                                          profile="source-only", limit=0)

    lbase, verdicts["ledger-base"] = one("Baseline", "ledger", "ledger-api")
    low = next((f for f in ws.findings(lbase) if f["severity"] == "low"), None)
    if low:
        from datetime import datetime, timedelta
        until = (datetime.now(UTC) + timedelta(days=90)).strftime("%Y-%m-%dT00:00:00Z")
        ws.decide(low["id"], "accepted_risk", actor="rex", role="reviewer",
                  reason="Internal-only endpoint; revisit next quarter", expires_at=until)
        print(f"  Reviewer rex accepted the risk of {low['id']} ({low['rule_id']}) until {until[:10]}\n")
    lfixed, verdicts["ledger-fixed"] = one("After fixes", "ledger", "ledger-api-fixed")
    print("== [ledger] Remediation check")
    print_comparison(ws.compare(lbase, lfixed, actor="rex"))
    print()

    out = home.parent / "exports"
    for fmt, name in (("html", "report.html"), ("sarif", "findings.sarif"), ("json", "evidence.json"),
                      ("csv", "findings.csv"), ("bundle", "evidence-bundle.zip")):
        ws.export(base, fmt, out / f"shopfront-baseline-{name}", actor="rex")
    from .export import verify_bundle
    bundle_ok, _ = verify_bundle(out / "shopfront-baseline-evidence-bundle.zip")
    backup_dir = home.parent / "backup"
    manifest = create_backup(ws, backup_dir, actor="ada")
    backup_ok, _, _ = verify_backup(backup_dir)
    ok, n, _ = ws.store.verify_audit()
    print(f"Exports: {out}/ (HTML, SARIF, JSON, CSV and an evidence bundle with a digest manifest: "
          f"{'verified' if bundle_ok else 'FAILED'})")
    print(f"Backup: {backup_dir} ({len(manifest['files'])} files, {'verified' if backup_ok else 'FAILED'})")
    print(f"Audit chain {'intact' if ok else 'BROKEN'} ({n} events)")
    print(f"Browse it: webaegis --workspace {home} serve   (sign in as ada, rex or oli)")
    expected = {"shop-base": "FAIL", "shop-fixed": "PASS", "shop-source-only": "INCOMPLETE",
                "ledger-base": "FAIL", "ledger-fixed": "PASS"}
    got = {k: v.verdict for k, v in verdicts.items()}
    all_ok = got == expected and ok and bundle_ok and backup_ok
    print("\nDemo result: " + ("all checks behaved as expected" if all_ok else f"UNEXPECTED {got}"))
    return 0 if all_ok else 3


def cmd_serve(args) -> int:
    import uvicorn

    from .api import create_app
    ws = _open(args)
    if not [u for u in ws.accounts.list_users() if u["role"] == "admin" and not u.get("disabled_at")]:
        print("Create an admin first: webaegis user add <name> --role admin", file=sys.stderr)
        return 3
    loopback = args.host in ("127.0.0.1", "localhost", "::1")
    if not loopback and not args.allow_remote:
        print("WebAegis binds to loopback by default. To listen on another address, put it behind TLS and pass "
              "--allow-remote --public-host NAME.", file=sys.stderr)
        return 3
    if args.plain_http_cookie and loopback:
        print("--plain-http-cookie is only needed with --allow-remote; loopback already uses it.", file=sys.stderr)
    if args.plain_http_cookie and not loopback:
        print("Warning: session cookies will be sent over plain HTTP. Only do this inside a container whose port "
              "is published on 127.0.0.1.", file=sys.stderr)
    hosts = ("127.0.0.1", "localhost", "[::1]") + tuple(args.public_host or ())
    ws.close()
    app = create_app(_home(args), cookie_secure=not loopback and not args.plain_http_cookie, allowed_hosts=hosts)
    print(f"WebAegis {__version__} on http://{args.host}:{args.port}  (API docs at /api/docs)")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


# --- parser --------------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="webaegis",
                                description="Local-first application security evidence workbench.")
    p.add_argument("--version", action="version", version=f"webaegis {__version__}")
    p.add_argument("--workspace", help="workspace directory (default ./.webaegis or $WEBAEGIS_HOME)")
    sub = p.add_subparsers(dest="command", required=True)

    def by(sp):
        sp.add_argument("--by", help="who is acting (default $WEBAEGIS_ACTOR or 'local')")

    s = sub.add_parser("init", help="create a workspace")
    s.add_argument("--advisories", help="offline advisory snapshot (OSV JSON file or folder)")
    s.add_argument("--source-root", action="append", help="only allow scopes under this folder (repeatable)")
    s.add_argument("--isolation", choices=["subprocess", "inline"])
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("project", help="create or list projects")
    ss = s.add_subparsers(dest="project_cmd", required=True)
    a = ss.add_parser("create")
    a.add_argument("name")
    a.add_argument("--description")
    by(a)
    ss.add_parser("list")
    s.set_defaults(fn=cmd_project)

    s = sub.add_parser("user", help="manage local users (passwords read from a prompt, stdin or --password-env)")
    ss = s.add_subparsers(dest="user_cmd", required=True)
    a = ss.add_parser("add")
    a.add_argument("username")
    a.add_argument("--role", choices=ROLES, required=True)
    a.add_argument("--password-env", help="read the password from this environment variable")
    by(a)
    a = ss.add_parser("passwd")
    a.add_argument("username")
    a.add_argument("--password-env")
    by(a)
    a = ss.add_parser("disable")
    a.add_argument("username")
    by(a)
    ss.add_parser("list")
    s.set_defaults(fn=cmd_user)

    s = sub.add_parser("scope", help="approve, list or revoke source roots")
    ss = s.add_subparsers(dest="scope_cmd", required=True)
    a = ss.add_parser("approve")
    a.add_argument("path")
    a.add_argument("--by", required=True)
    a.add_argument("--purpose", required=True)
    a.add_argument("--days", type=int, default=30)
    a.add_argument("--project", help="project name (default: 'default')")
    a.add_argument("--fixture-profile", help="fixture profile that passive reports must name")
    r = ss.add_parser("revoke")
    r.add_argument("scope_id")
    r.add_argument("--by", required=True)
    lst = ss.add_parser("list")
    lst.add_argument("--project")
    s.set_defaults(fn=cmd_scope)

    s = sub.add_parser("advisories", help="import an offline OSV advisory export")
    ss = s.add_subparsers(dest="adv_cmd", required=True)
    a = ss.add_parser("import")
    a.add_argument("source", help="OSV JSON file, folder or zip")
    a.add_argument("--generated-at", help="when the export was produced (ISO time)")
    by(a)
    s.set_defaults(fn=cmd_advisories)

    s = sub.add_parser("snapshot", help="freeze an approved directory into an immutable snapshot")
    s.add_argument("path")
    s.add_argument("--label")
    s.add_argument("--project")
    s.add_argument("--json", action="store_true")
    by(s)
    s.set_defaults(fn=cmd_snapshot)

    s = sub.add_parser("analyze", help="run the offline checks on a snapshot")
    s.add_argument("snapshot_id")
    s.add_argument("--profile", default="default")
    s.add_argument("--json", action="store_true")
    by(s)
    s.set_defaults(fn=cmd_analyze)

    s = sub.add_parser("cancel", help="cancel a queued or running run")
    s.add_argument("run_id")
    by(s)
    s.set_defaults(fn=cmd_cancel)

    s = sub.add_parser("runs", help="list runs")
    s.add_argument("--project")
    s.set_defaults(fn=cmd_runs)

    for name, fn, helptext in (("status", cmd_status, "run status and coverage"),
                               ("coverage", cmd_coverage, "per-file coverage")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("run_id")
        s.add_argument("--json", action="store_true")
        s.set_defaults(fn=fn)

    s = sub.add_parser("findings", help="list findings for a run")
    s.add_argument("run_id")
    s.add_argument("--severity", choices=list(SEVERITY_ORDER), help="this severity and above")
    s.add_argument("--state", choices=STATES)
    s.add_argument("--adapter")
    s.add_argument("--rule")
    s.add_argument("--q", help="text search in title and location")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_findings)

    s = sub.add_parser("show", help="show one finding, its evidence and review history")
    s.add_argument("finding_id")
    s.set_defaults(fn=cmd_show)

    s = sub.add_parser("review", help="record a triage decision")
    s.add_argument("finding_id")
    s.add_argument("state", choices=STATES)
    s.add_argument("--by", required=True)
    s.add_argument("--role", choices=["operator", "reviewer"], default="operator")
    s.add_argument("--reason", required=True)
    s.add_argument("--expires", help="ISO time with zone, required for false_positive and accepted_risk")
    s.add_argument("--revision", type=int, help="revision you are building on (default: current)")
    s.add_argument("--comparison", help="comparison id, required for verified_resolved")
    s.set_defaults(fn=cmd_review)

    s = sub.add_parser("exceptions", help="list false positives and accepted risks with their expiry")
    s.add_argument("--project")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_exceptions)

    s = sub.add_parser("compare", help="compare a baseline run with a candidate run")
    s.add_argument("baseline")
    s.add_argument("candidate")
    s.add_argument("--json", action="store_true")
    by(s)
    s.set_defaults(fn=cmd_compare)

    s = sub.add_parser("gate", help="evaluate the policy gate (exit 0/1/2/3/4)")
    s.add_argument("run_id")
    s.add_argument("--policy", help="policy JSON file (default: the workspace's current policy)")
    s.add_argument("--baseline", help="baseline run for new-findings-only policies")
    s.add_argument("--json", action="store_true")
    by(s)
    s.set_defaults(fn=cmd_gate)

    s = sub.add_parser("policy", help="show, set or list policy revisions")
    ss = s.add_subparsers(dest="policy_cmd", required=True)
    ss.add_parser("show")
    a = ss.add_parser("set")
    a.add_argument("file")
    by(a)
    ss.add_parser("history")
    s.set_defaults(fn=cmd_policy)

    s = sub.add_parser("export", help="write a sanitized JSON, SARIF, HTML, CSV or evidence-bundle export")
    s.add_argument("run_id")
    s.add_argument("--format", choices=["json", "sarif", "html", "csv", "bundle"], required=True)
    s.add_argument("--out", help="also write a copy here")
    s.add_argument("--policy")
    by(s)
    s.set_defaults(fn=cmd_export)

    s = sub.add_parser("verify-export", help="check a SARIF file or an evidence bundle")
    s.add_argument("path")
    s.set_defaults(fn=cmd_verify_export)

    s = sub.add_parser("rules", help="list the rule catalog")
    s.add_argument("--adapter")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_rules)

    s = sub.add_parser("audit", help="verify, checkpoint or read the audit hash chain")
    s.add_argument("audit_cmd", choices=["verify", "checkpoint", "log"])
    s.add_argument("file", nargs="?", help="checkpoint file (for 'checkpoint')")
    s.add_argument("--checkpoint", help="checkpoint file to verify against (for 'verify')")
    s.add_argument("--limit", type=int, default=30)
    by(s)
    s.set_defaults(fn=cmd_audit)

    s = sub.add_parser("backup", help="create, verify or restore a backup")
    ss = s.add_subparsers(dest="backup_cmd", required=True)
    a = ss.add_parser("create")
    a.add_argument("dest")
    by(a)
    a = ss.add_parser("verify")
    a.add_argument("src")
    a = ss.add_parser("restore")
    a.add_argument("src")
    a.add_argument("dest", help="new, empty workspace directory")
    s.set_defaults(fn=cmd_backup)

    s = sub.add_parser("retention", help="purge staged source copies older than N days")
    s.add_argument("--days", type=int)
    by(s)
    s.set_defaults(fn=cmd_retention)

    s = sub.add_parser("doctor", help="check the workspace and recover interrupted runs")
    s.set_defaults(fn=cmd_doctor)

    s = sub.add_parser("ci", help="snapshot, analyze, gate and write SARIF in one step")
    s.add_argument("path")
    s.add_argument("--project")
    s.add_argument("--profile", default="default")
    s.add_argument("--policy")
    s.add_argument("--baseline")
    s.add_argument("--sarif")
    s.add_argument("--advisories")
    s.add_argument("--approve-as", help="approve the path as a scope for this run, recorded under this name")
    by(s)
    s.set_defaults(fn=cmd_ci)

    s = sub.add_parser("evaluate", help="run the plan's evaluation experiments on the bundled fixtures")
    s.add_argument("--fixtures")
    s.add_argument("--out", help="write a Markdown report here")
    s.set_defaults(fn=cmd_evaluate)

    s = sub.add_parser("demo", help="run the bundled end-to-end demo")
    s.add_argument("--fixtures")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("serve", help="start the web UI and API (sign-in required)")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--allow-remote", action="store_true")
    s.add_argument("--public-host", action="append", help="Host header to accept when not on loopback")
    s.add_argument("--plain-http-cookie", action="store_true",
                   help="with --allow-remote: do not mark the session cookie Secure (container on 127.0.0.1 only)")
    s.set_defaults(fn=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (NotFound, SnapshotError, ReviewError, AuthError, Conflict, CapacityError, BackupError, SchemaError,
            ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CODES["ERROR"]


if __name__ == "__main__":
    sys.exit(main())
