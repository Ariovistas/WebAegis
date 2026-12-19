# WebAegis

[![ci](https://github.com/Ariovistas/WebAegis/actions/workflows/ci.yml/badge.svg)](https://github.com/Ariovistas/WebAegis/actions/workflows/ci.yml)
![Python 3.11-3.13](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![Tests: 247 passing](https://img.shields.io/badge/tests-247%20passing-3ccf8e)
![Rules: 86](https://img.shields.io/badge/rules-86-5aa9ff)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

**Turn security checks into a release decision you can explain, review and reproduce.**

WebAegis is a local-first application security workbench. It freezes a folder you approved into an
immutable snapshot, runs six offline checks on it in isolated worker processes (source code, secrets,
dependencies, API contract, recorded HTTP headers and imported passive scanner reports), records exactly
what was and was not checked, and turns the result into a gate verdict with a CI exit code. Reviewers
triage findings with expiring exceptions, compare a fix against the baseline, and export SARIF, HTML,
CSV, JSON or a signed-off evidence bundle. Every step lands in a hash-chained audit log.

It is defensive by design. It reads only folders an admin approved, never runs the code it reads,
never sends a request to the sites or APIs it reads about, and never stores a secret value.

![Run page: gate verdict with reasons, per-check coverage and isolated worker attempts](docs/screenshots/run.png)

---

## Contents

- [Highlights](#highlights) · [Architecture](#architecture) · [Quick start](#quick-start) · [The demo](#the-demo)
- [Web UI](#web-ui) · [Command line](#command-line) · [HTTP API](#http-api) · [Use it in CI](#use-it-in-ci)
- [Evaluation](#evaluation) · [Plan coverage](#plan-coverage) · [Project layout](#project-layout) · [Safety](#safety)

## Highlights

| | |
|---|---|
| **Approved scope only** | An admin approves a folder per project (who, why, until when, max 365 days). Anything outside an active scope is refused; revoking a scope cancels its queued runs. Optional `source_roots` fence the whole workspace. |
| **Immutable snapshots** | Files are copied and SHA-256 hashed into a manifest with explicit exclusions (no symlinks, no `.git`/`node_modules`, binaries and huge files listed). Workers re-verify every hash before reading. |
| **Six offline checks, 86 rules** | `static` (32 Python AST and JS rules), `secrets` (values discarded at once), `dependencies` (pip pins, npm lockfiles v1-v3 against an OSV snapshot), `openapi` (effective security per operation, OAS 3.x and Swagger 2), `headers` (CSP, HSTS, cookies, CORS), `passive` (imports ZAP passive alerts only when a provenance file proves a passive scan of a local fixture). Full list in [docs/RULES.md](docs/RULES.md). |
| **Isolated workers** | Each check runs in its own `python -I` process with a scrubbed environment, CPU/file/descriptor limits, a socket guard (plus an empty network namespace where the kernel allows it), a timeout, an output cap, leases and retries. A crash or hang marks that check *failed*, never *clean*. |
| **Coverage first** | Every check reports per file: scanned, partial, failed, skipped or unavailable. Missing advisory data or a required check outside the profile makes the gate `INCOMPLETE`, never `PASS`. |
| **Stable findings** | Versioned fingerprints keep the same finding id when a line moves, keep look-alike issues separate, and never merge across projects. |
| **Governed review** | `open → confirmed → fix_proposed → verified_resolved`, plus `false_positive` and `accepted_risk` that need a reviewer, a reason and an expiry. Decisions are append-only with optimistic revisions. `verified_resolved` needs a comparison that proves the finding gone. |
| **Honest comparisons** | Baseline vs candidate gives *new*, *persistent*, *resolved* and *cannot tell yet* (file not checked, profile or advisory data changed, or the same rule fired on a moved file, which a reviewer can confirm as the same issue). |
| **Policy gate** | `PASS`/`FAIL`/`INCOMPLETE`/`ERROR`/`CANCELED`, exit codes 0-4, every reason kept. Policies are versioned; exact-rule ignores need a reason; `new_findings_only` needs a baseline. |
| **Sign-in and roles** | scrypt passwords, server-side sessions, CSRF tokens, lockout after repeated failures. Roles: *operator* (runs, basic triage), *reviewer* (exceptions, verification, exports, audit), *admin* (scopes, users, policy). |
| **Evidence you can hand over** | SARIF 2.1.0 (validated), escaped standalone HTML, CSV with formula-injection guards, sanitized JSON and a ZIP bundle with a SHA-256 manifest that `webaegis verify-export` checks. Exports are stored once by digest and re-checked on download. |
| **Audit, backup, retention** | SHA-256 hash-chained audit log with external checkpoints; online backup with a verified manifest; restore into an empty folder; retention purges old staged source while keeping evidence. |

## Architecture

```mermaid
flowchart LR
    subgraph Clients
        UI[Web UI<br/>plain JS, strict CSP]
        CLI[webaegis CLI]
        CI[CI job<br/>webaegis ci]
    end
    subgraph Server["FastAPI /api/v1 (loopback by default)"]
        AUTH[Sessions, CSRF,<br/>roles, lockout]
        WS[Workspace service]
    end
    subgraph Core
        SCOPE[Scope approval<br/>C001] --> SNAP[Immutable snapshot<br/>C002]
        SNAP --> COORD[Coordinator<br/>leases, retries, cancel<br/>C003]
        COORD -->|job on stdin| W1[[worker: static]]
        COORD --> W2[[worker: secrets]]
        COORD --> W3[[worker: dependencies]]
        COORD --> W4[[worker: openapi / headers / passive]]
        W1 & W2 & W3 & W4 -->|AdapterResult JSON| COMMIT[Validate evidence,<br/>fingerprint, commit<br/>C010-C011]
        COMMIT --> REVIEW[Review and exceptions<br/>C012]
        COMMIT --> CMP[Comparisons<br/>C013]
        REVIEW & CMP --> GATE[Policy gate<br/>C014]
        GATE --> EXP[Exports and bundles<br/>C015]
    end
    DB[(SQLite WAL<br/>migrations v1→v2)]
    AUDIT[(Hash-chained audit<br/>+ checkpoints)]
    BLOB[(Blob store<br/>by SHA-256)]
    UI & CLI & CI --> AUTH --> WS --> SCOPE
    COMMIT & REVIEW & GATE --> DB
    WS --> AUDIT
    EXP --> BLOB
```

Workers never touch the database: they read the staged snapshot and print one JSON result, and the
coordinator validates and commits it in a single transaction. More detail in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and the [threat model](docs/THREAT_MODEL.md).

## Quick start

Requires Python 3.11 or newer. No external scanners or network access are needed.

```bash
git clone https://github.com/Ariovistas/WebAegis.git
cd WebAegis
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
webaegis --workspace demo/.webaegis demo
webaegis --workspace demo/.webaegis serve
```

Open <http://127.0.0.1:8765> and sign in with one of the demo's throwaway accounts:

| User | Role | Password (demo workspace only) |
|---|---|---|
| `ada` | admin | `demo-admin-password` |
| `rex` | reviewer | `demo-reviewer-password` |
| `oli` | operator | `demo-operator-password` |

Or with Docker (publishes on 127.0.0.1 only and builds the demo workspace on first start):

```bash
docker compose up --build
```

## The demo

`webaegis demo` builds a complete workspace from the bundled fixtures and checks that every step
behaves as expected (exit code 0 when it does). Two fictional projects, each with a vulnerable and a
fixed version:

- **shopfront**: a Python and JavaScript web shop (`fixtures/sample-app`, `fixtures/sample-app-fixed`).
- **ledger**: a Node service with an OpenAPI contract, recorded headers and a ZAP passive report
  (`fixtures/ledger-api`, `fixtures/ledger-api-fixed`).

```text
== [shopfront] Baseline: sample-app (profile default)
  run run_60613760ca05: status COMPLETE
  findings: 28 (1 critical, 10 high, 11 medium, 5 low, 1 info)
  GATE: FAIL (exit 1)
    - [FAIL] critical WAD-DEMO-2026-0003 at web/package-lock.json (npm @demo/templatr 2.1.0)
    - [FAIL] high PY-SQL-STRING at app/server.py:25
    ...
== [shopfront] After fixes: sample-app-fixed (profile default)
  findings: 1 (1 low)
  GATE: PASS (exit 0)
== [shopfront] Remediation check: baseline vs after fixes
    candidate-resolved 27, persistent 1, new 0, indeterminate 0
  Reviewer rex verified fnd_55d7b3ba5b96 (WAD-DEMO-2026-0003) as resolved using comparison cmp_e0ee4cfb84c3
== [shopfront] Same code, source-only profile
  GATE: INCOMPLETE (exit 2)
    - [INCOMPLETE] required check 'dependencies' is not in the run's profile
== [ledger] Baseline: ledger-api
  run status PARTIAL   (one ZAP alert came from an active rule and was not imported)
  findings: 33, GATE: FAIL
== [ledger] After fixes: ledger-api-fixed
  findings: 0, GATE: PASS
Exports: HTML, SARIF, JSON, CSV and a verified evidence bundle. Backup verified. Audit chain intact.

Demo result: all checks behaved as expected
```

## Web UI

Plain HTML and JavaScript served by the API, no build step, a strict Content-Security-Policy and every
API value written with `textContent`. Pages show what the signed-in role can do.

| | |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Finding drawer with evidence and review history](docs/screenshots/finding.png) |
| **Overview**: projects, recent runs, severity bars | **Finding drawer**: evidence, fix, digest, decision form and history |
| ![Comparison](docs/screenshots/comparison.png) | ![Ledger run with a partial passive import](docs/screenshots/run-ledger.png) |
| **Comparison**: resolved, new and undecided findings | **Ledger run**: PARTIAL because an active-scan alert was refused |
| ![Audit](docs/screenshots/audit.png) | ![Admin](docs/screenshots/admin.png) |
| **Audit log** with live chain verification | **Admin**: users and approved scopes |

`scripts/ui_smoke.js` signs in and clicks through every page in jsdom (21 checks, also run in CI), and
`scripts/screenshots.py` regenerates these screenshots with Chromium through PyQt6-WebEngine.

## Command line

```text
webaegis init [--advisories FILE] [--source-root DIR] [--isolation subprocess|inline]
webaegis user add|passwd|disable|list          # passwords via prompt, stdin or --password-env
webaegis project create|list
webaegis scope approve PATH --by NAME --purpose TEXT [--days N] [--project P] | revoke | list
webaegis advisories import OSV_EXPORT
webaegis snapshot PATH [--project P] [--label L]
webaegis analyze SNAPSHOT [--profile default|source-only|supply-chain|contract]
webaegis runs | status RUN | coverage RUN | cancel RUN
webaegis findings RUN [--severity high] [--state open] [--adapter static] [--rule ID] [--q TEXT]
webaegis show FINDING | review FINDING STATE --by NAME --reason TEXT [--expires ISO] [--comparison CMP]
webaegis exceptions | compare BASE CANDIDATE
webaegis gate RUN [--policy FILE] [--baseline RUN]          # exit 0 PASS, 1 FAIL, 2 INCOMPLETE, 3 ERROR, 4 CANCELED
webaegis policy show|set FILE|history
webaegis export RUN --format json|sarif|html|csv|bundle [--out FILE]
webaegis verify-export FILE                                  # SARIF schema checks or bundle digests
webaegis rules [--adapter A]
webaegis audit verify [--checkpoint FILE] | checkpoint FILE | log
webaegis backup create DIR | verify DIR | restore DIR NEW_WORKSPACE
webaegis retention [--days N] | doctor
webaegis ci PATH [--approve-as NAME] [--sarif FILE] [--policy FILE] [--baseline RUN]
webaegis evaluate [--out docs/benchmarks.md] | demo | serve
```

The operator guide walks through a full workflow on your own code: [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md).

## HTTP API

Versioned under `/api/v1`, with interactive docs at `/api/docs` once signed in. Sign in with a
password to get an HttpOnly session cookie plus a CSRF token, or ask for a bearer token for scripts
(`"want_token": true`). Mutating calls with a cookie need the `X-CSRF-Token` header; run creation
accepts an `Idempotency-Key`. Lists use opaque cursors. Host and Origin are checked and bodies are
size-limited. Endpoint list and examples: [docs/API.md](docs/API.md).

```bash
curl -s -c jar -H 'content-type: application/json' \
     -d '{"username":"rex","password":"demo-reviewer-password"}' http://127.0.0.1:8765/api/v1/auth/login
curl -s -b jar http://127.0.0.1:8765/api/v1/runs | jq '.items[] | {id, status, findings_by_severity}'
```

## Use it in CI

```yaml
- run: pip install webaegis   # or pip install -e . from a checkout
- run: |
    webaegis --workspace "$RUNNER_TEMP/wa" ci . \
      --approve-as github-actions --advisories advisories/osv-export.json \
      --policy webaegis-policy.json --sarif webaegis.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: webaegis.sarif }
```

`webaegis ci` snapshots, analyzes, gates and writes SARIF in one step and returns the gate's exit code.
A policy file (the bundled [webaegis-policy.json](webaegis-policy.json) is this without the ignore entry):

```json
{
  "version": 1,
  "fail_on_severity": "high",
  "min_confidence": "medium",
  "required_adapters": ["static", "secrets", "dependencies", "openapi", "headers"],
  "max_advisory_age_days": null,
  "new_findings_only": false,
  "ignore_rules": [{"rule": "PY-WEAK-HASH", "reason": "MD5 used for cache keys only"}]
}
```

## Evaluation

`webaegis evaluate` runs the plan's eight experiments offline on the bundled fixtures and writes
[docs/benchmarks.md](docs/benchmarks.md). CI runs it on every push.

| Experiment | Result | What it checks |
|---|---|---|
| E01 Worker isolation | PASS 6/6 | a worker cannot reach a local listener, cannot see host environment markers, and is stopped on hang, output flood, crash and cancel |
| E02 Secret redaction | PASS | 4 planted fake markers searched in 14 outputs (DB dump, exports, API, backup): 0 leaks |
| E03 Static rule accuracy | PASS | 32 rules, precision 1.00 and recall 1.00 on the labeled corpus |
| E04 Advisory matching | PASS 8/8 | version ranges, name normalization, aliases, exact lockfile inventory |
| E05 OpenAPI auth semantics | PASS | 6 inheritance/override cases, 0 operations wrongly called protected |
| E06 Finding identity | PASS 4/4 | ids survive line shifts, twins stay separate, projects never merge |
| E07 Gate consistency | PASS | library, CLI and API return the same verdict and reasons |
| E08 Recovery and restore | PASS 5/5 | expired leases recovered, partial bundles rejected, restore loses and duplicates nothing |

![Per-rule accuracy on the labeled corpus](docs/rule-accuracy.svg)

The rule corpus in `fixtures/rule-corpus/` was written for this project, so E03 shows the rules do what
they claim on known cases; it is not a measure of accuracy on real-world code.

## Plan coverage

Built against the design plan (capabilities C001-C018).

| Capability | Status |
|---|---|
| C001 scope, C002 snapshots | Built: per-project scopes with revisions, expiry and revocation; hashed manifests |
| C003 worker isolation and jobs | Built at process level: `python -I` workers, rlimits, socket guard, netns where available, leases, retries, cancel, reconcile. Not container or seccomp sandboxing |
| C004-C008 offline checks | Built with in-house analyzers (Python `ast`, JS patterns, OSV JSON, OpenAPI, header recordings) |
| C009 passive reports | Built: ZAP JSON import gated on a provenance file (passive scan, local fixture profile, drained queue) |
| C010-C015 evidence to exports | Built: typed evidence, fingerprints, review, comparisons and associations, versioned policy gate, five export formats |
| C016 operator UI | Built as a dependency-free JS app (the plan suggests React/TypeScript) |
| C017 access and privacy, C018 audit/backup | Built: sign-in, roles, CSRF, lockout, hash chain with checkpoints, backup/restore, retention |
| Pinned Semgrep, Gitleaks, OSV-Scanner adapters | Not built: the adapter contract is ready for them, but this version ships its own analyzers |
| Release qualification gates G01-G12 | Partly: covered by the test suite, the experiments and CI rather than a separate qualification run |

## Project layout

```text
src/webaegis/
  adapters/       static_rules, secrets, dependencies, openapi, headers, passive
  worker.py       isolated adapter process          jobs.py      coordinator, leases, retries
  workspace.py    scopes, snapshots, runs, review   store.py     SQLite schema, migrations, audit chain
  policy.py       gate evaluator                    review.py    state machine and exception rules
  identity.py     fingerprints                      export.py    SARIF/HTML/CSV/JSON/bundle
  auth.py         users, sessions, roles            api.py       FastAPI app
  backup.py       backup, restore, retention        evaluation.py  experiments E01-E08
  cli.py          the webaegis command              static/      web UI
fixtures/         sample-app(+fixed), ledger-api(+fixed), advisories, rule-corpus
tests/            247 tests
docs/             architecture, threat model, API, operator guide, ADRs, rules, benchmarks, screenshots
scripts/          ui_smoke.js, screenshots.py, docker-entrypoint.sh
```

## Development

```bash
make install     # pip install -e ".[dev]"
make lint        # ruff
make test        # pytest (WEBAEGIS_ISOLATION=inline keeps unit tests fast; isolation has its own tests)
make demo        # end-to-end demo
make evaluate    # regenerate docs/benchmarks.md
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## Safety

- Run WebAegis only on code you own or are authorized to assess. It reads files; it does not scan live hosts.
- Everything under `fixtures/` is fictional and inert, and its credentials are fake values in no real
  provider format. Never deploy that code.
- The server binds to 127.0.0.1. Listening elsewhere needs `--allow-remote`, a `--public-host` and TLS in front.
- The workspace `staging/` folder holds copies of snapshotted source, so treat the workspace like the
  repository. The database, exports, API, logs and backups never hold secret values (tested in E02).
- Findings are tool observations, not proof of exploitability, and no findings is not proof of safety.

Report problems with WebAegis itself as described in [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).

---

Part of [my software portfolio](https://ariovistas.github.io): projects across AI, security, cloud, DevOps, backend and web.
