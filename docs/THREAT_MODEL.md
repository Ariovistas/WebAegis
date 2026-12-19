# Threat model

WebAegis reads untrusted source code and untrusted reports and turns them into records people act
on. The main risks are: the analyzed code or reports attacking the tool, secrets leaking into
durable records, people bypassing review, and records being changed after the fact.

## Assets

- Source copies in `staging/` (as sensitive as the repository).
- Findings, decisions, gate results and exports (they drive release decisions).
- The audit chain and its checkpoints.
- User accounts and sessions.

## Trust boundaries

| Boundary | What crosses it | Controls |
|---|---|---|
| Approved folder → snapshot | Arbitrary files | Scope must be active; symlinks never followed; size and count limits; binaries excluded; SHA-256 manifest |
| Snapshot → worker | Staged files | Fresh `python -I` process, scrubbed environment, rlimits (CPU, file size, open files, no core), socket guard plus empty network namespace where permitted, private scratch dir, timeout, output cap |
| Worker → coordinator | One JSON result | Size cap, strict schema validation (rule id pattern, length caps, typed locators), fingerprints computed by the coordinator, single transaction |
| Reports → passive adapter | ZAP JSON | Imported only with a provenance file naming a passive scan of the scope's fixture profile; active-rule alerts and zero-confidence alerts dropped; attack strings and query values not kept |
| Browser → API | HTTP | Sessions with HttpOnly SameSite=Strict cookies, CSRF token on unsafe methods, Host and Origin allow-lists, body limit, lockout, role checks per route |
| Workspace → exports/backups | Files leaving the tool | No secret values anywhere (E02), digests in manifests, verify commands |

## Threats and mitigations

| Threat | Mitigation | Verified by |
|---|---|---|
| Analyzed code runs or phones home | Code is parsed, never imported or executed; workers cannot open sockets | E01, `test_jobs.py` |
| Adapter hang or output flood stalls the system | Timeout, output cap, retries, partial coverage | E01, `test_jobs.py` |
| Secret values copied into DB, exports, API or backups | The secrets adapter discards each value as soon as it matches and keeps only rule, file and line; messages are capped and the API returns only an allow-listed set of metadata keys | E02, `test_workflow.py` |
| YAML bombs and deep nesting in specs | Alias limit, depth limit, duplicate-key rejection | `test_adapters.py` |
| Stored XSS through finding titles or paths | UI writes with `textContent`; CSP without inline script; HTML export escapes everything | `test_api.py`, `test_export.py` |
| Spreadsheet formula injection via CSV | Dangerous leading characters neutralized | `test_export.py` |
| An operator hides a finding | Suppression needs the reviewer role, a reason and an expiry of at most 365 days | `test_auth.py`, `test_api.py` |
| A fix is claimed without proof | `verified_resolved` needs a compatible comparison that shows the finding gone | `test_workspace.py` |
| Missing coverage reads as clean | Gate returns INCOMPLETE for missing checks, failed files, stale advisories | `test_policy.py` |
| Records edited after the fact | Hash-chained audit with external checkpoints; append-only decisions | `test_store.py`, `test_backup.py` |
| Session theft or CSRF | HttpOnly, SameSite=Strict, Secure off loopback, CSRF token, hashed tokens at rest, expiry | `test_auth.py`, `test_api.py` |
| Password guessing | scrypt, same error for unknown user and wrong password, lockout after 5 failures | `test_auth.py` |
| DNS rebinding against the local server | Host header allow-list | `test_api.py` |
| A tampered backup is restored | Manifest digests verified before restore; audit head must match | `test_backup.py` |

## Out of scope and known limits

- Process isolation is not a container or seccomp sandbox. A deliberately malicious adapter
  (not analyzed code) could do more than these limits allow; adapters are part of the trusted code base.
- The built-in analyzers are pattern and AST based. They miss data-flow issues a full SAST tool finds.
- Network namespace isolation depends on the kernel allowing unprivileged user namespaces; otherwise
  the socket guard is the only network control (the attempt records which one applied).
- No multi-tenant hosting: one workspace serves one team on a trusted machine.
