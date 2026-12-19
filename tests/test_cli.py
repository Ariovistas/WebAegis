"""The command line: every subcommand, exit codes and the bundled demo."""

import json

import pytest

from webaegis.cli import main


@pytest.fixture
def cli(tmp_path, fixtures_copy, capsys, monkeypatch):
    home = tmp_path / "ws"
    monkeypatch.setenv("WEBAEGIS_ISOLATION", "inline")

    def run(*argv):
        code = main(["--workspace", str(home), *map(str, argv)])
        out = capsys.readouterr()
        return code, out.out, out.err

    run("init", "--advisories", fixtures_copy / "advisories" / "demo-advisories.json")
    run("scope", "approve", fixtures_copy, "--by", "tester", "--purpose", "cli tests", "--days", "1")
    run.home = home
    run.fx = fixtures_copy
    return run


def _snap(cli, folder):
    code, out, _ = cli("snapshot", cli.fx / folder, "--json")
    assert code == 0
    return json.loads(out)["id"]


def _run(cli, folder, profile="default"):
    code, out, _ = cli("analyze", _snap(cli, folder), "--profile", profile, "--json")
    assert code == 0
    return json.loads(out)["id"]


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0 and "webaegis" in capsys.readouterr().out


def test_init_reports_workspace(cli):
    code, out, _ = cli("init")
    assert code == 0 and "Workspace ready" in out


def test_gate_exit_codes(cli):
    base, fixed = _run(cli, "sample-app"), _run(cli, "sample-app-fixed")
    assert cli("gate", base)[0] == 1
    assert cli("gate", fixed)[0] == 0
    assert cli("gate", _run(cli, "sample-app-fixed", "source-only"))[0] == 2
    code, out, _ = cli("gate", base, "--json")
    assert json.loads(out)["verdict"] == "FAIL"


def test_canceled_run_gates_as_4(cli):
    from webaegis.workspace import Workspace
    ws = Workspace(cli.home)
    rid = ws.queue_run(_snap(cli, "sample-app"))
    ws.close()
    assert cli("cancel", rid)[0] == 0
    assert cli("gate", rid)[0] == 4


def test_listing_commands(cli):
    rid = _run(cli, "sample-app")
    for argv in (("runs",), ("status", rid), ("coverage", rid), ("findings", rid), ("exceptions",),
                 ("project", "list"), ("scope", "list"), ("policy", "show"), ("policy", "history"),
                 ("audit", "log"), ("rules",)):
        code, out, err = cli(*argv)
        assert code == 0, (argv, err)


def test_findings_filters(cli):
    rid = _run(cli, "sample-app")
    _, out, _ = cli("findings", rid, "--json")
    every = json.loads(out)
    _, out, _ = cli("findings", rid, "--severity", "high", "--json")
    high = json.loads(out)
    assert high and len(high) < len(every)
    assert all(f["severity"] in ("high", "critical") for f in high)
    _, out, _ = cli("findings", rid, "--adapter", "dependencies", "--json")
    assert {f["adapter"] for f in json.loads(out)} == {"dependencies"}


def test_review_show_and_compare(cli):
    base, fixed = _run(cli, "sample-app"), _run(cli, "sample-app-fixed")
    _, out, _ = cli("findings", base, "--json")
    fid = json.loads(out)[0]["id"]
    assert cli("review", fid, "confirmed", "--by", "oli", "--reason", "reproduced")[0] == 0
    code, out, _ = cli("show", fid)
    assert code == 0 and "confirmed" in out
    code, out, _ = cli("compare", base, fixed, "--json")
    assert code == 0 and json.loads(out)["candidate_resolved"]


def test_review_rules_are_enforced(cli):
    base = _run(cli, "sample-app")
    _, out, _ = cli("findings", base, "--json")
    fid = json.loads(out)[0]["id"]
    code, _, err = cli("review", fid, "accepted_risk", "--by", "oli", "--reason", "x",
                       "--expires", "2030-01-01T00:00:00+00:00")
    assert code == 3 and "error" in err


def test_policy_set_and_gate_with_file(cli, tmp_path):
    rid = _run(cli, "sample-app")
    pol = tmp_path / "p.json"
    pol.write_text(json.dumps({"fail_on_severity": "critical", "required_adapters": ["static"]}))
    assert cli("gate", rid, "--policy", pol)[0] in (0, 1)
    assert cli("policy", "set", pol)[0] == 0
    _, out, _ = cli("policy", "show")
    assert json.loads(out)["policy"]["fail_on_severity"] == "critical"


def test_bad_policy_is_an_error(cli, tmp_path):
    pol = tmp_path / "p.json"
    pol.write_text(json.dumps({"fail_on_severity": "sometimes"}))
    assert cli("policy", "set", pol)[0] == 3


@pytest.mark.parametrize("fmt", ["json", "sarif", "html", "csv", "bundle"])
def test_export_formats(cli, tmp_path, fmt):
    rid = _run(cli, "sample-app")
    out_file = tmp_path / f"out.{'zip' if fmt == 'bundle' else fmt}"
    code, out, _ = cli("export", rid, "--format", fmt, "--out", out_file)
    assert code == 0 and out_file.exists() and out_file.stat().st_size > 0
    if fmt in ("sarif", "bundle"):
        assert cli("verify-export", out_file)[0] == 0


def test_verify_export_rejects_bad_sarif(cli, tmp_path):
    bad = tmp_path / "bad.sarif"
    bad.write_text(json.dumps({"version": "1.0", "runs": []}))
    assert cli("verify-export", bad)[0] != 0


def test_audit_checkpoint_and_verify(cli, tmp_path):
    _run(cli, "sample-app-fixed")
    chk = tmp_path / "audit.jsonl"
    assert cli("audit", "checkpoint", chk)[0] == 0
    assert cli("audit", "verify", "--checkpoint", chk)[0] == 0


def test_backup_commands(cli, tmp_path):
    _run(cli, "sample-app-fixed")
    assert cli("backup", "create", tmp_path / "bk")[0] == 0
    assert cli("backup", "verify", tmp_path / "bk")[0] == 0
    assert cli("backup", "restore", tmp_path / "bk", tmp_path / "restored")[0] == 0
    code, _, _ = main(["--workspace", str(tmp_path / "restored"), "audit", "verify"]), None, None
    assert code == 0


def test_retention_and_doctor(cli):
    _run(cli, "sample-app-fixed")
    assert cli("retention", "--days", "30")[0] == 0
    code, out, _ = cli("doctor")
    assert code in (0, 2) and out


def test_user_management(cli, monkeypatch):
    monkeypatch.setenv("WA_TEST_PW", "cli-test-password-1")
    assert cli("user", "add", "ada", "--role", "admin", "--password-env", "WA_TEST_PW")[0] == 0
    code, out, _ = cli("user", "list")
    assert "ada" in out and "admin" in out
    assert cli("user", "passwd", "ada", "--password-env", "WA_TEST_PW")[0] == 0
    assert cli("user", "disable", "ada")[0] == 0
    monkeypatch.setenv("WA_SHORT", "x")
    assert cli("user", "add", "bob", "--role", "operator", "--password-env", "WA_SHORT")[0] == 3


def test_project_and_scope_revoke(cli):
    assert cli("project", "create", "billing")[0] == 0
    code, out, _ = cli("scope", "approve", cli.fx / "ledger-api", "--by", "t", "--purpose", "p", "--project", "billing")
    assert code == 0
    _, out, _ = cli("scope", "list", "--project", "billing")
    scope_id = out.split()[0]
    assert cli("scope", "revoke", scope_id, "--by", "t")[0] == 0


def test_snapshot_outside_scope_fails(cli, tmp_path):
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "a.py").write_text("x = 1\n")
    code, _, err = cli("snapshot", tmp_path / "elsewhere")
    assert code == 3 and "scope" in err.lower()


def test_ci_one_shot(tmp_path, fixtures_copy, capsys):
    sarif = tmp_path / "r.sarif"
    code = main(["--workspace", str(tmp_path / "ci"), "ci", str(fixtures_copy / "sample-app"),
                 "--approve-as", "ci-bot", "--advisories", str(fixtures_copy / "advisories" / "demo-advisories.json"),
                 "--sarif", str(sarif)])
    assert code == 1 and json.loads(sarif.read_text())["version"] == "2.1.0"
    code = main(["--workspace", str(tmp_path / "ci2"), "ci", str(fixtures_copy / "sample-app")])
    assert code == 3
    assert "scope" in capsys.readouterr().err.lower()


def test_advisories_import(cli):
    code, out, _ = cli("advisories", "import", cli.fx / "advisories" / "demo-advisories.json")
    assert code == 0


def test_unknown_run_is_an_error(cli):
    assert cli("gate", "run_missing")[0] == 3


def test_serve_requires_an_admin(cli):
    code, _, err = cli("serve", "--port", "0")
    assert code != 0 and "admin" in err.lower()


def test_serve_refuses_remote_without_flag(cli, monkeypatch):
    monkeypatch.setenv("WA_TEST_PW", "cli-test-password-1")
    cli("user", "add", "ada", "--role", "admin", "--password-env", "WA_TEST_PW")
    code, _, err = cli("serve", "--host", "0.0.0.0")
    assert code != 0


def test_demo_runs_end_to_end(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code = main(["--workspace", str(tmp_path / "demo" / ".webaegis"), "demo"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "all checks behaved as expected" in out
    assert (tmp_path / "demo" / "exports").exists()
