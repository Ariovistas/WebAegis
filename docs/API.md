# WebAegis HTTP API (v1)

The same server that hosts the web UI exposes a JSON API under `/api/v1`. It binds to
`127.0.0.1` by default. The live OpenAPI document is at `/api/openapi.json` and the
interactive explorer at `/api/docs` (both need the server running).

## Authentication

Every route except `GET /api/v1/health` and `POST /api/v1/auth/login` needs a signed-in user.

| How | When to use | Extra rule |
|---|---|---|
| `webaegis_session` cookie (HttpOnly, SameSite=Strict; Secure when served beyond loopback) | The browser UI | Every `POST`/`PUT` must send the `X-CSRF-Token` header returned by login |
| `Authorization: Bearer <token>` | Scripts and CI | Log in with `"want_token": true`; no CSRF header needed |

Five wrong passwords in a row lock the account for a while (`429 throttled`). Sessions
expire after 12 hours. Passwords are stored as scrypt hashes; session tokens are stored hashed.

```bash
# Sign in as the demo reviewer and keep the bearer token
TOKEN=$(curl -s http://127.0.0.1:8765/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"rex","password":"demo-reviewer-password","want_token":true}' | jq -r .token)

curl -s http://127.0.0.1:8765/api/v1/runs -H "authorization: Bearer $TOKEN" | jq '.items[0]'
```

## Transport guards

* Unknown `Host` headers get `400 bad_host` (DNS-rebinding guard). Add names with `serve --public-host`.
* Cross-origin `Origin` on a write gets `403 bad_origin`.
* Bodies over 1 MiB get `413 too_large`.
* Every response carries a strict Content-Security-Policy (`default-src 'self'`, no inline script),
  `X-Frame-Options: DENY`, `nosniff`, `no-referrer` and `Cache-Control: no-store`.

## Errors

Errors are JSON: `{"error": "<code>", "detail": "<message>"}`.

| Status | `error` | Meaning |
|---|---|---|
| 401 | `unauthenticated` | No session, expired session or wrong password |
| 403 | `denied`, `bad_origin` | Your role cannot do this, or a cross-origin write |
| 404 | `not_found` | Unknown id |
| 409 | `conflict`, `stale` | Duplicate, reused idempotency key, or a review built on an old revision |
| 413 | `too_large` | Body over 1 MiB |
| 422 | `invalid`, `invalid_snapshot` | Validation failed (FastAPI field errors use its own `detail` list) |
| 429 | `throttled`, `busy` | Login lockout, or the run queue is full (`Retry-After: 10`) |

## Paging

List routes that can grow (`/runs`, `/runs/{id}/findings`, ...) return
`{"items": [...], "next_cursor": "...", "total": N}`. Pass `cursor=<next_cursor>` and
`limit` (1 to 200) to read the next page. `next_cursor` is `null` on the last page.
The audit log pages differently: `limit` (up to 500) and `before=<seq>`, newest first.

## Idempotent run creation

`POST /api/v1/runs` accepts an `Idempotency-Key` header. Repeating the same key with the same
body returns the first response; the same key with a different body is `409 conflict`.

## Roles

| Permission | operator | reviewer | admin |
|---|:-:|:-:|:-:|
| read projects, runs, findings, comparisons, policy | ✓ | ✓ | ✓ |
| create snapshots, runs, comparisons; cancel runs; evaluate the gate | ✓ | ✓ | ✓ |
| triage: open, confirmed, fix_proposed | ✓ | ✓ | |
| triage: false_positive, accepted_risk (with expiry), verified_resolved | | ✓ | |
| accept or reject a moved-finding association | | ✓ | |
| create and download exports, read the audit log | | ✓ | ✓ |
| create projects, approve or revoke scopes, change policy, manage users | | | ✓ |

Admins deliberately cannot triage: the person who sets policy is not the person who waives findings.

## Routes

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/api/v1/health` | none | `{status, version, schema_version}` |
| POST | `/api/v1/auth/login` | none | `{username, password, want_token?}` → role, permissions, csrf_token, token? |
| POST | `/api/v1/auth/logout` | signed in | Ends this session |
| GET | `/api/v1/auth/session` | signed in | Who am I, and my permissions |
| GET | `/api/v1/meta` | read | Version, profiles, review states, export formats, current policy |
| GET | `/api/v1/rules` | read | Rule catalog (86 rules) |
| GET | `/api/v1/stats` | read | Counts for the overview page |
| GET, POST | `/api/v1/projects` | read / project.create | `{name, description}` |
| GET | `/api/v1/projects/{ref}` | read | By id or name |
| GET, POST | `/api/v1/scopes` | read / scope.approve | `{project, root, purpose, days, fixture_profile?}`; only admins see root paths |
| POST | `/api/v1/scopes/{id}/revoke` | scope.revoke | |
| GET, POST | `/api/v1/snapshots` | read / snapshot.create | `{project, root, label?}`; root must sit inside a live scope |
| GET | `/api/v1/snapshots/{id}` | read | Manifest summary |
| GET, POST | `/api/v1/runs` | read / run.create | `{snapshot_id, profile}` → `202`, queued |
| GET | `/api/v1/runs/{id}` | read | Status, progress, adapter coverage |
| POST | `/api/v1/runs/{id}/cancel` | run.cancel | `202` |
| GET | `/api/v1/runs/{id}/coverage` | read | Per-file, per-adapter coverage |
| GET | `/api/v1/runs/{id}/findings` | read | Filters: `severity`, `state`, `adapter`, `rule`, `q` |
| GET | `/api/v1/runs/{id}/gates` | read | Gate history for the run |
| GET | `/api/v1/findings/{id}` | read | Evidence, current state, decision history |
| POST | `/api/v1/findings/{id}/decisions` | by target state | `{state, reason, expected_revision, expires_at?, comparison_id?}` |
| GET | `/api/v1/exceptions` | read | False positives and accepted risks with expiry |
| POST | `/api/v1/comparisons` | comparison.create | `{baseline_run, candidate_run}` |
| GET | `/api/v1/comparisons/{id}` | read | new / persistent / candidate_resolved / indeterminate + associations |
| POST | `/api/v1/associations/{id}/decision` | association.decide | `{accept: true|false}` |
| GET, PUT | `/api/v1/policy` | read / policy.update | PUT body is the policy object; every save is a new revision |
| POST | `/api/v1/gates` | gate.evaluate | `{run_id, baseline_run?}` → `{verdict, exit_code, reasons}` |
| POST | `/api/v1/runs/{id}/exports` | export.create | `{format: json|sarif|html|csv|bundle}` |
| GET | `/api/v1/exports` | export.read | Optional `run_id` filter |
| GET | `/api/v1/exports/{id}/download` | export.read | Digest re-checked before sending |
| GET | `/api/v1/audit` | audit.read | `limit`, `before`, `entity`; newest first |
| GET | `/api/v1/audit/verify` | audit.read | Re-walks the hash chain |
| GET, POST | `/api/v1/users` | user.manage | `{username, role, password}` (10+ characters) |
| POST | `/api/v1/users/{name}/disable` | user.manage | Ends that user's sessions |

## A full flow with curl

```bash
H=(-H "authorization: Bearer $TOKEN" -H 'content-type: application/json')
API=http://127.0.0.1:8765/api/v1

SNAP=$(curl -s "${H[@]}" $API/snapshots -d '{"project":"demo","root":"/path/inside/an/approved/scope"}' | jq -r .id)
RUN=$(curl -s "${H[@]}" -H "Idempotency-Key: demo-1" $API/runs -d "{\"snapshot_id\":\"$SNAP\"}" | jq -r .id)
curl -s "${H[@]}" $API/runs/$RUN | jq '{status, progress}'          # poll until completed
curl -s "${H[@]}" "$API/runs/$RUN/findings?severity=high" | jq '.items[] | {rule_id, title, state}'
curl -s "${H[@]}" $API/gates -d "{\"run_id\":\"$RUN\"}" | jq
```
