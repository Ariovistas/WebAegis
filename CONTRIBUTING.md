# Contributing

Thanks for helping. A few ground rules keep WebAegis trustworthy.

## Set up

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
make check          # ruff + pytest + demo
```

The UI smoke test needs Node 20+ and a running demo server:

```bash
npm install --no-save jsdom@24
make demo && (make serve &) && sleep 3
make ui-smoke
```

## Rules for changes
- **No live targets.** Tests and fixtures must never reach the network or a host you do not own.
  Workers block sockets; keep it that way.
- **Fake values only.** Never commit anything that looks like a real credential. Use obviously
  fake placeholders and avoid real provider key formats.
- **Coverage before findings.** A new adapter must report per-file coverage, including why a file
  was skipped. A silent adapter is a bug.
- **Every rule needs test cases.** For a static rule, add a labelled positive line
  (`expect: RULE-ID`) to the `*_insecure.*` files in `fixtures/rule-corpus/` and keep the
  `*_benign.*` files quiet; `tests/test_rules_corpus.py` checks both. Other adapters have
  cases in their own test files.
- **State changes are audited.** Anything that changes state writes an audit event in the same
  transaction.
- Run `ruff check src tests` and `pytest -q` before opening a pull request.

## Architecture decisions
Significant design changes get a short ADR in `docs/adr/`.
