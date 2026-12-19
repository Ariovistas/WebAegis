# ADR 0004: A dependency-free JavaScript UI served by the API

**Status:** accepted (1.0.0)

## Context
The plan sketches a React front end. For a local security tool, a large npm dependency tree is
attack surface and a build step to maintain.

## Decision
Ship the UI as three static files (HTML, CSS, one JavaScript module) served by FastAPI under a
strict Content-Security-Policy with no inline script. All DOM is built with `textContent`, never
`innerHTML`, so finding text from scanned code cannot become markup. A jsdom smoke test
(`scripts/ui_smoke.js`) signs in and walks every page in CI.

## Consequences
* No `node_modules` at runtime and nothing to bundle; the wheel carries the UI.
* Fewer conveniences than a component framework. The UI is deliberately small: lists, a finding
  drawer with triage, comparison, exceptions, policy, exports, audit and admin pages.
