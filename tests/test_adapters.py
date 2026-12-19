import json

from webaegis.adapters import headers, openapi, secrets, static_rules
from webaegis.adapters.dependencies import AdvisoryDB, parse_package_lock, parse_requirements

from conftest import ADVISORIES


def rules(evidence):
    return sorted(e.rule_id for e in evidence)


def test_python_rules_find_unsafe_calls_and_skip_safe_ones():
    code = (
        "import yaml, subprocess, hashlib\n"
        "eval(user)\n"
        "yaml.load(data)\n"
        "yaml.safe_load(data)\n"
        "yaml.load(data, Loader=yaml.SafeLoader)\n"
        "subprocess.run(cmd, shell=True)\n"
        "subprocess.run(['ls', path])\n"
        "db.execute(f\"SELECT * FROM t WHERE id = {x}\")\n"
        "db.execute('SELECT * FROM t WHERE id = ?', (x,))\n"
        "text = 'eval(not code)'\n"
    )
    found = static_rules.scan_python("a.py", code)
    assert rules(found) == ["PY-EVAL", "PY-SHELL-INJECTION", "PY-SQL-STRING", "PY-UNSAFE-DESERIALIZE"]
    assert {e.locator.start_line for e in found} == {2, 3, 6, 8}


def test_js_rules_ignore_comments():
    code = "el.innerHTML = html;\n// eval(x)\n/* new Function('a') */\nel.textContent = t;\neval(rule);\n"
    found = static_rules.scan_javascript("a.js", code)
    assert [(e.rule_id, e.locator.start_line) for e in found] == [("JS-INNERHTML", 1), ("JS-EVAL", 5)]


def test_secret_values_are_never_kept():
    key_id = "AKIA" + "Q" * 16  # built at runtime so this file holds no key-shaped string
    token = "Zr7Lm2Xv8Pt4Yw6Bn1Hc5Jd0Fs9K"
    text = f'API_TOKEN = "{token}"\naws_id = "{key_id}"\npassword = "changeme-please"[:0]\nSECRET = "xxxxxxxxxxxxxxxx"\n'
    found = secrets.scan_text("cfg.py", text)
    assert rules(found) == ["SECRET-AWS-ACCESS-KEY-ID", "SECRET-GENERIC-ASSIGNMENT"]
    dumped = json.dumps([e.model_dump() for e in found])
    assert token not in dumped and key_id not in dumped
    assert any(e.meta.get("hint") == "API_TOKEN" for e in found)


def test_openapi_security_semantics():
    doc = {
        "openapi": "3.1.0",
        "security": [{"bearer": []}],
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            "/a": {"post": {"responses": {"401": {}}}},                            # inherits root: protected
            "/b": {"delete": {"security": [], "responses": {}}},                   # [] removes auth
            "/c": {"put": {"security": [{}, {"bearer": []}], "responses": {"401": {}}}},  # anonymous OR bearer
            "/d": {"post": {"security": [], "x-public": True, "responses": {}}},   # explicitly public
            "/e": {"get": {"security": [{"ghost": []}], "responses": {"403": {}}}},
            "/f": {"get": {"responses": {"200": {"$ref": "https://example.invalid/r.yaml"}, "401": {}}}},
        },
    }
    found, ops, unresolved = openapi.inspect("api.yaml", doc)
    by_rule = {(e.rule_id, e.locator.pointer) for e in found}
    assert ("API-NO-AUTH-MUTATION", "/paths/~1b/delete") in by_rule
    assert ("API-ANONYMOUS-ALTERNATIVE", "/paths/~1c/put") in by_rule
    assert ("API-UNDEFINED-SCHEME", "/paths/~1e/get") in by_rule
    assert not any(p.startswith("/paths/~1a/") or p.startswith("/paths/~1d/") for r, p in by_rule
               if r not in ("API-NO-AUTH-ERRORS", "API-MISSING-RESPONSES"))
    assert unresolved == 1
    assert {o["operation"]: o["declared_security"] for o in ops}["PUT /c"] == "anonymous OR bearer"


def test_duplicate_yaml_keys_are_rejected():
    import pytest
    import yaml
    with pytest.raises((ValueError, yaml.YAMLError)):
        openapi.load_document("x.yaml", "openapi: 3.1.0\npaths: {}\npaths: {}\n")


def test_header_checks_are_conditional():
    rec = {"exchanges": [
        {"label": "GET /", "url_scheme": "https", "content_type": "text/html",
         "response_headers": [["Content-Security-Policy-Report-Only", "default-src 'self'"],
                              ["Set-Cookie", "sid=REDACTED-VALUE; Secure"]]},
        {"label": "GET /plain", "content_type": "application/json",
         "response_headers": [["X-Content-Type-Options", "nosniff"]]},
    ]}
    found, unknown = headers.inspect("rec.json", rec)
    assert unknown == 1  # no transport recorded: HSTS not judged
    assert "HTTP-NO-CSP" in rules(found)  # report-only does not count as enforcing
    assert "HTTP-NO-HSTS" in rules(found)
    assert not any(e.locator.exchange == "GET /plain" and e.rule_id.startswith("HTTP-NO-HSTS") for e in found)
    assert "REDACTED-VALUE" not in json.dumps([e.model_dump() for e in found])


def test_dependency_parsing_and_matching():
    pkgs, bad = parse_requirements("Flask==3.0.3\ndemo_yamlparse==1.2.0\nrequests>=2\n-e git+https://x/y\n")
    assert pkgs == [("flask", "3.0.3"), ("demo-yamlparse", "1.2.0")]
    assert len(bad) == 2
    lock = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/@demo/templatr": {"version": "2.1.0"}}})
    assert parse_package_lock(lock) == ([("@demo/templatr", "2.1.0")], [])

    db = AdvisoryDB.load(ADVISORIES)
    assert [r["id"] for r in db.match("PyPI", "demo-yamlparse", "1.2.0")] == ["WAD-DEMO-2026-0001"]
    assert db.match("PyPI", "demo-yamlparse", "1.4.0") == []
    assert [r["id"] for r in db.match("PyPI", "demo-httpclient", "0.9.1")] == ["WAD-DEMO-2026-0002"]
    assert db.match("PyPI", "demo-httpclient", "0.8.9") == []
    # Same package name in another ecosystem stays distinct.
    assert [r["id"] for r in db.match("npm", "@demo/templatr", "2.1.0")] == ["WAD-DEMO-2026-0003"]
