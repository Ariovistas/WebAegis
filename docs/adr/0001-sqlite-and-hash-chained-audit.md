# ADR 0001: One SQLite file with a hash-chained audit log

**Status:** accepted (1.0.0)

## Context
WebAegis is a single-team, local-first tool. Every decision a person makes (approving a scope,
waiving a finding, changing policy) has to be explainable later, and nobody should be able to
quietly rewrite that history.

## Decision
Keep all state in one SQLite database in WAL mode with versioned migrations. Every state change
writes an `audit_event` row in the same transaction. Each event stores the SHA-256 of the previous
event plus its own canonical JSON, so editing or deleting any row breaks the chain.
`webaegis audit checkpoint` writes the current head to a file that can be stored elsewhere;
`audit verify --checkpoint` proves the log has not been truncated or rebuilt since.

## Consequences
* Zero external services: `pip install` and go. Backups are a consistent copy of one file plus exports.
* One writer at a time. That is fine for the expected load; the run queue serializes heavy work.
* The chain detects tampering but cannot stop a person with write access to the file from
  rebuilding it. Off-box checkpoints close that gap.
