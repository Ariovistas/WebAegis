# Operator guide

This guide walks through using WebAegis on **your own** code: a repository you own or are
authorized to assess. WebAegis reads files and recorded reports. It never runs the code it reads
and never sends a request to any host it reads about.

All commands accept `--workspace DIR` (default `$WEBAEGIS_HOME`, then `./.webaegis`).

## 1. Create a workspace

```bash
webaegis init --source-root ~/code          # only scopes under ~/code can ever be approved
webaegis project create shop-api --description "Payments API" --by alice
```

`--isolation subprocess` (the default) runs each check in its own worker process with a scrubbed
environment, network calls blocked, CPU, file-size and open-file limits, and a hard timeout. `inline` exists for tests.

## 2. Add people

```bash
export NEW_PW='choose-a-long-password'
webaegis user add alice --role admin    --password-env NEW_PW
webaegis user add rita  --role reviewer --password-env NEW_PW   # use a different password in real life
webaegis user add omar  --role operator --password-env NEW_PW
unset NEW_PW
```

Without `--password-env` the password is read from a prompt (or from stdin when piped).
Roles: **operator** runs checks and does basic triage; **reviewer** can also waive findings,
verify fixes and download exports; **admin** owns policy, scopes and users but cannot triage.

## 3. Approve what may be read

```bash
webaegis scope approve ~/code/shop-api --project shop-api --by alice \
  --purpose "Pre-release review of the payments API" --days 14
webaegis scope list --project shop-api
```

Scopes expire. A snapshot outside a live scope, or through a symlink that leaves it, is refused.

## 4. Import advisories (optional)

The dependency check works offline from an OSV export you download yourself:

```bash
webaegis advisories import ./osv-pypi.zip --generated-at 2026-12-01T00:00:00Z --by alice
```

The gate can refuse to pass when the snapshot is older than `max_advisory_age_days`.

## 5. Snapshot and analyze

```bash
SNAP=$(webaegis snapshot ~/code/shop-api --project shop-api --label v1.4.0 --by omar --json | jq -r .id)
RUN=$(webaegis analyze "$SNAP" --by omar --json | jq -r .id)
webaegis status "$RUN"
webaegis coverage "$RUN"
```

A snapshot is an immutable, hashed copy (files over 1 MB, more than 5,000 files and symlinks are
recorded as skipped rather than read). Coverage tells you which files each check really looked at,
so a quiet run is never mistaken for a clean one.

## 6. Review findings

```bash
webaegis findings "$RUN" --severity high
webaegis show <finding-id>
webaegis review <finding-id> confirmed --by omar --reason "Reproduced in staging config"
webaegis review <finding-id> accepted_risk --by rita --role reviewer \
  --reason "Internal-only admin route; tracked in TICKET-12" --expires 2027-03-01T00:00:00+00:00
webaegis exceptions --project shop-api
```

Waivers (`false_positive`, `accepted_risk`) need a reviewer, a reason and an expiry with a time
zone, at most 365 days out. When a waiver expires the finding counts against the gate again.

## 7. Prove a fix

```bash
SNAP2=$(webaegis snapshot ~/code/shop-api --project shop-api --label v1.4.1 --by omar --json | jq -r .id)
RUN2=$(webaegis analyze "$SNAP2" --by omar --json | jq -r .id)
webaegis compare "$RUN" "$RUN2" --by omar
webaegis review <finding-id> verified_resolved --by rita --role reviewer \
  --reason "Gone in v1.4.1" --comparison <comparison-id>
```

A finding only counts as resolved when the same check covered the same file in both runs. If a
file was skipped or a check failed, the finding is *indeterminate*, not fixed. When code moved,
the comparison proposes an association that a reviewer accepts or rejects.

## 8. Gate and export

```bash
webaegis policy show
webaegis policy set my-policy.json --by alice
webaegis gate "$RUN2" --baseline "$RUN" ; echo "exit=$?"     # 0 pass, 1 fail, 2 incomplete, 3 error, 4 canceled
webaegis export "$RUN2" --format sarif  --out shop-api.sarif --by rita
webaegis export "$RUN2" --format bundle --out shop-api-evidence.zip --by rita
webaegis verify-export shop-api-evidence.zip
```

## 9. Use it in CI

```bash
webaegis ci . --project shop-api --policy webaegis-policy.json \
  --sarif webaegis.sarif --approve-as "ci@shop-api"
```

`ci` snapshots, analyzes, gates and writes SARIF in one step and exits with the gate's code.
`--approve-as` records a one-day scope for the checkout in the audit log.

## 10. Serve the web UI

```bash
webaegis serve                       # http://127.0.0.1:8765, sign-in required
```

The server only answers on loopback unless you pass `--allow-remote` together with
`--public-host <name>`. Put it behind HTTPS before you do that.

## 11. Keep it healthy

```bash
webaegis doctor                              # schema, audit chain, requeue interrupted runs
webaegis audit verify
webaegis audit checkpoint audit-2026-12.json --by alice   # store this file somewhere else
webaegis audit verify --checkpoint audit-2026-12.json
webaegis backup create /backups/webaegis-2026-12-18 --by alice
webaegis backup verify /backups/webaegis-2026-12-18
webaegis backup restore /backups/webaegis-2026-12-18 ./restored-workspace
webaegis retention --days 30 --by alice      # drop staged source copies, keep findings and audit
```

Treat the workspace like the repository itself: `staging/` holds copies of the source you snapshot.
The database, exports and API never hold secret values.
