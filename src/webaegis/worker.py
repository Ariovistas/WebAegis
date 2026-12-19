"""Isolated adapter worker (plan capability C003).

The coordinator starts one worker process per adapter attempt::

    python -I -m webaegis.worker            # job description on stdin, result on stdout

The worker gets a fixed, minimal environment (no inherited secrets), a private scratch
directory as its working directory, CPU/file/descriptor limits, and no network: socket
creation is disabled before any adapter code is imported, and where the kernel allows
unprivileged namespaces the process also moves into an empty network namespace. It reads
only the staged snapshot named in the job, re-verifies every file against the manifest,
and writes one JSON document (an ``AdapterResult``) to stdout. The coordinator, not the
worker, owns the database: a worker can never write findings directly.
"""

from __future__ import annotations

import json
import os
import socket
import sys

MAX_INPUT = 64 * 1024 * 1024


class NetworkDisabled(OSError):
    pass


def _deny_network() -> str:
    """Make sure adapter code cannot open sockets. Returns how isolation was achieved."""
    how = "socket-guard"
    unshare = getattr(os, "unshare", None)
    flags = getattr(os, "CLONE_NEWUSER", 0) | getattr(os, "CLONE_NEWNET", 0)
    if unshare and flags:
        try:
            unshare(flags)
            how = "netns+socket-guard"
        except OSError:
            pass

    def _blocked(*_args, **_kwargs):
        raise NetworkDisabled("network access is disabled inside WebAegis workers")

    socket.socket = _blocked  # type: ignore[assignment,misc]
    socket.create_connection = _blocked  # type: ignore[assignment]
    socket.getaddrinfo = _blocked  # type: ignore[assignment]
    return how


def _limits(cpu_seconds: int, max_file_bytes: int) -> None:
    try:
        import resource
    except ImportError:  # pragma: no cover - not on POSIX
        return
    for name, value in (("RLIMIT_CPU", cpu_seconds), ("RLIMIT_FSIZE", max_file_bytes), ("RLIMIT_NOFILE", 256),
                        ("RLIMIT_CORE", 0)):
        res = getattr(resource, name, None)
        if res is None:
            continue
        try:
            soft, hard = resource.getrlimit(res)
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(res, (value, hard))
        except (ValueError, OSError):
            pass


def run_job(job: dict, isolation: str = "inline") -> dict:
    """Execute one adapter on a staged snapshot. Shared by subprocess and inline modes."""
    from pathlib import Path

    from .adapters import ADAPTERS
    from .contract import AdapterResult, Coverage
    from .snapshot import Asset, SnapshotView

    name = job["adapter"]
    adapter = ADAPTERS[name]
    view = SnapshotView(Path(job["staging"]), [Asset(**a) for a in job["assets"]])
    try:
        if job.get("test_behavior") and os.environ.get("WEBAEGIS_TEST_HOOKS") == "1":
            _test_behavior(job["test_behavior"])
        result = adapter.run(view, dict(job.get("ctx") or {}))
    except Exception as exc:  # an adapter bug degrades coverage; it never crashes the run
        result = AdapterResult(adapter=name, adapter_version=adapter.VERSION,
                               coverage=[Coverage(adapter=name, asset="*", state="failed",
                                                  reason=f"adapter-error: {type(exc).__name__}")])
    out = result.model_dump()
    out["isolation"] = isolation
    return out


def _test_behavior(kind: str) -> None:  # pragma: no cover - exercised in subprocess tests
    """Deterministic misbehaviour for the isolation tests (only with WEBAEGIS_TEST_HOOKS=1)."""
    import time

    if kind == "hang":
        time.sleep(3600)
    elif kind == "crash":
        os._exit(17)
    elif kind == "network" or kind.startswith("network:"):
        port = int(kind.split(":", 1)[1]) if ":" in kind else 9
        socket.create_connection(("127.0.0.1", port), timeout=2)
    elif kind.startswith("env:"):
        if kind.split(":", 1)[1] in os.environ:
            raise RuntimeError("host environment variable visible in worker")
    elif kind == "flood":
        sys.stdout.write("x" * (32 * 1024 * 1024))
        sys.stdout.flush()


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        return 3
    job = json.loads(raw)
    limits = job.get("limits") or {}
    _limits(int(limits.get("cpu_seconds", 120)), int(limits.get("max_file_bytes", 16 * 1024 * 1024)))
    how = _deny_network()
    result = run_job(job, isolation=f"subprocess/{how}")
    sys.stdout.write(json.dumps(result))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
