# ledger-api (demo fixture, intentionally insecure)

A tiny fictional Express service used by the WebAegis demo. It is never run, installed or
deployed: WebAegis only reads these files. Every package name, host and value is fake.

`reports/staging.zap.json` is a hand-written stand-in for a ZAP passive-scan report taken
against an isolated local fixture; its `.provenance.json` sidecar records how it was made.
`../ledger-api-fixed` is the same service after the fixes.
