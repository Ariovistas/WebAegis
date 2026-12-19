# ADR 0003: The gate needs coverage, not just an empty findings list

**Status:** accepted (1.0.0)

## Context
Most scanners report "0 findings" when they could not read a file. A CI gate built on that
passes exactly when it knows least.

## Decision
Every adapter reports per-file coverage (`scanned`, `partial`, `skipped`, `unavailable`, `failed`) with a
reason. The gate returns `INCOMPLETE` (exit 2) when a required adapter lacks coverage, even if no
findings exist. Comparisons apply the same rule: a finding absent from the candidate run counts as
resolved only when the same adapter fully covered the same file in both runs; otherwise it is
`indeterminate`.

## Consequences
* Teams see "we did not check this" instead of a false green.
* Policy can list `required_adapters` so a team can decide which gaps block a release.
* `verified_resolved` needs a comparison id, so "fixed" always points at evidence.
