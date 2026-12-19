# Shopfront, after fixes (fixture)

The same app as `../sample-app/` with the high-severity problems fixed:
no eval, parameterized SQL, safe YAML loading, no shell, secrets read from the
environment, upgraded dependencies, a tightened API contract and safer headers.

One low-severity item is left on purpose (MD5 used for a cache key), so the demo
shows a gate that passes with a known, low-risk finding still listed.
