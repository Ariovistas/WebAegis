# Changelog

All notable changes to WebAegis. The format follows [Keep a Changelog](https://keepachangelog.com/).

## 1.0.0 (2026-12-18)

A large build-out of the beta toward the full design plan.

### Added
- **Accounts and roles.** Local users with scrypt passwords, operator / reviewer / admin roles,
  hashed session tokens, CSRF tokens for cookie sessions, bearer tokens for scripts, login lockout
  after five failures, and `webaegis user add|passwd|disable|list`.
- **Projects and scopes.** Multiple projects, scopes with purpose, expiry, revocation and optional
  `--source-root` limits; snapshots outside a live scope are refused.
- **Isolated workers.** A run queue with leases, retries, cancellation and crash recovery. Each
  adapter runs in its own `python -I` worker with a scrubbed environment, sockets blocked, resource
  limits, a timeout and a 16 MB output cap.
- **86 rules** across six adapters (static Python/JS, secrets, OpenAPI, headers, passive scanner
  reports, dependencies), with a catalog in `docs/RULES.md` and a labelled rule corpus.
- **Review workflow.** Revisioned decisions with optimistic locking, reviewer-only waivers with
  required expiry, `verified_resolved` tied to a comparison, regression reopening.
- **Comparisons** with coverage-aware `indeterminate` results and reviewer-approved associations
  for moved code.
- **Policy revisions** (`ignore_rules`, `required_adapters`, `new_findings_only`,
  `max_advisory_age_days`, `min_confidence`) and gate history.
- **Exports:** CSV with formula-injection guards and a ZIP evidence bundle with a SHA-256 manifest,
  alongside JSON, SARIF 2.1.0 and HTML; `webaegis verify-export`.
- **Operations:** `backup create|verify|restore`, `retention`, `doctor`, audit checkpoints,
  schema v2 with migrations.
- **Web UI rebuilt:** sign-in, overview, runs with live progress, finding drawer with triage and
  history, compare, exceptions, policy editor, exports, audit and admin pages.
- **HTTP API v1** with paging cursors, idempotency keys, strict security headers and Host/Origin checks.
- `webaegis ci`, `webaegis evaluate` (experiments E01 to E08) and an expanded `webaegis demo`.
- Dockerfile, docker-compose.yml, GitHub Actions CI (lint, tests on Python 3.11 to 3.13, demo,
  evaluation, UI smoke test, Docker build), Makefile.
- Docs: architecture, threat model, API, operator guide, ADRs, benchmarks, screenshots.

### Changed
- The web UI now requires sign-in; `serve` refuses non-loopback addresses unless `--allow-remote`
  and `--public-host` are given.
- Tests grew from 29 to 247; the code base is lint-clean under ruff.

## 0.1.0b1 (beta)

First working slice of the WebAegis plan: scope approval, immutable
source snapshots, five built-in offline checks (Python/JS static rules, secrets with
redaction, dependency advisories, OpenAPI security declarations, recorded HTTP headers),
a typed evidence contract, per-check coverage, stable finding identity, review
decisions with expiring exceptions, a policy gate with CI exit codes, baseline vs fix
comparison, JSON/SARIF/HTML exports, a hash-chained audit log and a local web UI.
