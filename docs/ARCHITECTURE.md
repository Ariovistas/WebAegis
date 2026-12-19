# Architecture

WebAegis is one Python package with a CLI, a FastAPI server and an isolated worker entry point, all
sharing one workspace folder.

## Workspace layout

```text
<workspace>/
  webaegis.db        SQLite (WAL). Schema v2, migrated forward on open; a newer schema is refused.
  config.json        isolation mode, timeouts, retention, advisory snapshot path, source_roots
  staging/<snap>/    read-only copies of snapshotted source (purged by retention)
  blobs/sha256/..    exports stored once by digest
  scratch/           per-attempt working directories for workers
```

## Data model

| Table | Purpose |
|---|---|
| `project`, `scope` | Projects and their approved source roots (revisioned, expiring, revocable) |
| `snapshot` | Manifest digest, scope, label, `source_purged_at` |
| `run`, `attempt` | Run state machine and per-check attempts with lease token, lease expiry, isolation mode and exit detail |
| `coverage` | Per check, per file: scanned / partial / failed / skipped / unavailable with a reason |
| `evidence`, `finding`, `occurrence` | Validated evidence records, stable findings by fingerprint, and which run saw which finding |
| `decision` | Append-only review decisions with revision numbers (unique per finding) |
| `comparison`, `association` | Baseline vs candidate results and proposed "same issue moved" links |
| `policy_revision`, `gate_result` | Versioned policies and every gate evaluation with its policy digest |
| `export` | Export metadata pointing at a blob digest |
| `user`, `session`, `login_attempt`, `idempotency` | Accounts (scrypt), hashed session tokens, throttling, idempotent run creation |
| `audit_event` | Hash chain: each row stores `sha256(prev_hash + canonical event)` |

## Run lifecycle

```mermaid
stateDiagram-v2
    [*] --> QUEUED: snapshot + profile
    QUEUED --> RUNNING: coordinator claims (lease)
    QUEUED --> CANCELED: cancel / scope revoked
    RUNNING --> COMPLETE: every check scanned its files
    RUNNING --> PARTIAL: some check failed, timed out or was partial
    RUNNING --> FAILED: run-level error, or interrupted by restore
    RUNNING --> CANCELED: cancel requested (nothing is published)
    RUNNING --> QUEUED: lease expired, reconcile()
```

1. `queue_run` checks the snapshot's scope is still active and the queue has capacity (`max_queued_runs`).
2. The coordinator thread (or `execute_run` in the CLI) claims the run and, for each check in the
   profile, creates an `attempt` with a lease. Attempt numbers continue across requeues.
3. In `subprocess` mode the job goes to `python -I -m webaegis.worker` on stdin. The worker sets
   rlimits, denies sockets, verifies every staged file against the manifest, runs one adapter and
   prints an `AdapterResult`. Output over the cap, invalid JSON, a crash, or the timeout each become a
   failed attempt; a crash or timeout is retried once.
4. The coordinator validates every evidence record against the contract (rule id pattern, length
   caps, typed locator shapes), computes fingerprints, and commits findings, occurrences and
   coverage in one transaction. A canceled run commits nothing.
5. `reconcile()` (run by `webaegis doctor` and at server start) requeues runs whose attempt leases
   expired, so a killed server never leaves a run stuck in RUNNING.

## Finding identity

`identity.py` derives a versioned fingerprint from the project, adapter, rule and a normalized
locator: for source, the file path plus a hash of the normalized line content and its occurrence
index (so moving a line keeps the id, and two identical lines stay two findings); for dependencies,
ecosystem, name and advisory; for specs, the JSON Pointer; for HTTP, the exchange and header.
Comparisons propose associations when the same rule fires on a renamed file or rewritten line,
and a reviewer accepts or rejects them.

## Gate

`policy.evaluate` is a pure function of the policy and a `GateInput` (run status, planned checks,
coverage, findings with their review state at evaluation time, advisory age, optional baseline
fingerprints). Priority is ERROR > INCOMPLETE > FAIL > PASS, with CANCELED for canceled runs. Every
reason is returned. The library, CLI and API all call the same function (experiment E07).

## Exports

SARIF 2.1.0 with rule indexes and a validator, HTML with every value escaped and its own CSP,
CSV with `= + - @` prefixed cells neutralized, JSON with the run, coverage, findings and gate, and a
ZIP bundle with a `MANIFEST.json` of SHA-256 digests. Exports are written atomically to the blob
store and re-hashed on every read.

## Web layer

`create_app()` serves `/api/v1` and the static UI. Middleware enforces allowed Host headers, an
Origin check for unsafe methods, a body size limit and security headers (CSP without inline script,
`frame-ancestors 'none'`, `no-referrer`, `nosniff`). A single lock serializes workspace access from
request threads; the coordinator runs in its own thread with its own connection.
