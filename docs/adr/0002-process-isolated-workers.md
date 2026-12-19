# ADR 0002: Run every check in an isolated worker process

**Status:** accepted (1.0.0)

## Context
Checks parse untrusted input: source files, OpenAPI documents, recorded scanner reports. A parser
bug or a pathological file must not hang the server, leak its environment or reach the network.

## Decision
The coordinator leases queued runs and starts a fresh Python worker (`python -I`) per adapter with
a scrubbed environment, socket creation blocked, resource limits (CPU seconds, file size, open
files, no core dumps) and a wall-clock timeout. The worker reads the frozen snapshot and writes
typed evidence back over a pipe. The coordinator validates every record before it touches the
database and computes finding fingerprints itself. Output over 16 MB is cut off and treated as a failure.

## Consequences
* A crash, hang or output flood becomes an `INCOMPLETE` coverage entry for that adapter, never a
  silent pass. Interrupted runs are requeued by `doctor` and at server start.
* This is process-level isolation, not a container or seccomp sandbox. The plan calls for stronger
  isolation for third-party scanners; that is listed as future work in the README.
* `WEBAEGIS_ISOLATION=inline` runs adapters in-process for fast tests.
