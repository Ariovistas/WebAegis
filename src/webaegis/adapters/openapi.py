"""OpenAPI 3.x contract inspection (plan capability C007).

Computes the *declared* security of every operation, following OpenAPI rules:

* an operation-level ``security`` replaces the root default;
* an empty list (``security: []``) removes authentication for that operation;
* entries in the list are OR alternatives, schemes inside one entry are all required;
* an empty object (``{}``) in the list is an anonymous alternative.

Parsing is bounded: YAML is loaded with a safe loader that rejects duplicate keys and
limits aliases and nesting; local ``$ref`` pointers are followed with cycle detection and
a traversal budget; external references are never fetched. Results describe what the
contract declares, not what the server enforces, and the specification is never used to
call any endpoint.

An optional ``webaegis.expectations.json`` file in the snapshot lists path patterns that
are *intended* to require authentication. It can only add checks, never remove them.
"""

from __future__ import annotations

import fnmatch
import json

import yaml

from ..contract import AdapterResult, Coverage, Evidence, SpecLocator
from ..snapshot import SnapshotView

NAME = "openapi"
VERSION = "1.0.0"

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MUTATING = {"put", "post", "delete", "patch"}
MAX_ALIASES = 100
MAX_DEPTH = 64
REF_BUDGET = 5_000
EXPECTATIONS_FILE = "webaegis.expectations.json"

# rule id -> (title, severity, confidence, cwe, remediation, OWASP API Top 10 2023)
RULES = {
    "API-NO-AUTH-MUTATION": ("State-changing operation declares no authentication", "high", "high", "CWE-306",
                             "Add a security requirement, or mark the operation x-public: true if it is meant to be open.",
                             "API2"),
    "API-EXPECTED-AUTH-MISSING": ("Operation expected to need authentication declares none", "high", "high",
                                  "CWE-306", "Add a security requirement that matches the intended protection.", "API5"),
    "API-ANONYMOUS-ALTERNATIVE": ("Authentication is optional", "medium", "high", "CWE-287",
                                  "Remove the empty {} alternative unless anonymous access is intended.", "API2"),
    "API-UNDEFINED-SCHEME": ("Security requirement names an undefined scheme", "high", "high", "CWE-287",
                             "Define the scheme under components.securitySchemes or fix the name.", "API2"),
    "API-APIKEY-IN-QUERY": ("API key sent in the query string", "medium", "high", "CWE-598",
                            "Send API keys in a header; query strings end up in logs, history and referrers.", "API2"),
    "API-BASIC-AUTH": ("HTTP Basic authentication scheme", "low", "high", "CWE-522",
                       "Prefer short-lived tokens; Basic sends a reusable password with every request.", "API2"),
    "API-OAUTH-IMPLICIT": ("OAuth implicit flow", "medium", "high", "CWE-287",
                           "Use the authorization code flow with PKCE; the implicit flow is deprecated.", "API2"),
    "API-NO-AUTH-ERRORS": ("Protected operation declares no 401/403 response", "low", "medium", None,
                           "Document 401 and 403 responses so clients and tests cover the failure paths.", None),
    "API-MISSING-RESPONSES": ("Operation declares no responses", "low", "high", None,
                              "Declare the responses the operation can return.", "API9"),
    "API-PLAINTEXT-SERVER": ("Server URL uses plain HTTP", "medium", "high", "CWE-319",
                             "Use https:// for every non-local server URL.", "API8"),
    "API-UNRESOLVED-REF": ("Reference could not be resolved locally", "info", "high", None,
                           "Inline the referenced definition or fix the pointer; external references are not fetched.",
                           None),
}


class SpecError(ValueError):
    pass


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader, node, deep=False):
    keys = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in keys:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
        keys.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def _depth(node, limit: int = MAX_DEPTH) -> int:
    stack = [(node, 1)]
    deepest = 0
    while stack:
        cur, d = stack.pop()
        deepest = max(deepest, d)
        if d > limit:
            raise SpecError("document nests deeper than the limit")
        if isinstance(cur, dict):
            stack.extend((v, d + 1) for v in cur.values())
        elif isinstance(cur, list):
            stack.extend((v, d + 1) for v in cur)
    return deepest


def load_document(path: str, text: str):
    if path.endswith(".json"):
        doc = json.loads(text, object_pairs_hook=_no_dup_pairs)
    else:
        aliases = sum(1 for tok in yaml.scan(text) if isinstance(tok, yaml.AliasToken))
        if aliases > MAX_ALIASES:
            raise SpecError("too many YAML aliases")
        doc = yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 - SafeLoader subclass
    _depth(doc)
    return doc


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise SpecError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _esc(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _resolve_pointer(doc, pointer: str):
    node = doc
    for raw in pointer.lstrip("/").split("/") if pointer not in ("", "/") else []:
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        else:
            raise KeyError(pointer)
    return node


def _walk_refs(node, pointer=""):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str):
                yield pointer, v
            else:
                yield from _walk_refs(v, f"{pointer}/{_esc(str(k))}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_refs(v, f"{pointer}/{i}")


def check_ref(doc, ref: str) -> str:
    """Follow a local reference chain. Returns 'ok', 'missing', 'cycle', 'external' or 'budget'."""
    if not ref.startswith("#"):
        return "external"
    seen = set()
    steps = 0
    while True:
        if ref in seen:
            return "cycle"
        seen.add(ref)
        steps += 1
        if steps > REF_BUDGET:
            return "budget"
        try:
            target = _resolve_pointer(doc, ref[1:])
        except KeyError:
            return "missing"
        nxt = target.get("$ref") if isinstance(target, dict) and len(target) == 1 else None
        if not isinstance(nxt, str):
            return "ok"
        if not nxt.startswith("#"):
            return "external"
        ref = nxt


def effective_security(root_security, op: dict):
    """Return the effective list of requirement alternatives for an operation."""
    if "security" in op:
        return op["security"] or []
    return root_security or []


def describe(requirements) -> str:
    if not requirements:
        return "none"
    alts = []
    for req in requirements:
        alts.append("anonymous" if not req else " AND ".join(sorted(req)))
    return " OR ".join(alts)


def inspect(path: str, doc: dict, expectations: dict | None = None) -> tuple[list[Evidence], list[dict], int]:
    found: list[Evidence] = []
    operations: list[dict] = []
    unresolved = 0
    expect_auth = [str(p) for p in (expectations or {}).get("require_auth", []) if isinstance(p, str)][:200]

    def add(rule_id: str, pointer: str, message: str, extra: dict | None = None) -> None:
        title, severity, confidence, cwe, remediation, api_top10 = RULES[rule_id]
        meta = {"remediation": remediation, **(extra or {})}
        if api_top10:
            meta["owasp_api"] = api_top10
        found.append(Evidence(
            adapter=NAME, adapter_version=VERSION, rule_id=rule_id, title=title, message=message[:500],
            severity=severity, confidence=confidence, cwe=cwe,
            locator=SpecLocator(path=path, pointer=pointer), meta=meta,
        ))

    for ptr, ref in _walk_refs(doc):
        state = check_ref(doc, ref)
        if state != "ok":
            unresolved += 1
            why = {"external": "External reference was not fetched",
                   "missing": "Local reference points to nothing",
                   "cycle": "Reference chain loops back on itself",
                   "budget": "Reference chain is too long to follow"}[state]
            add("API-UNRESOLVED-REF", ptr or "/", f"{why}; this part of the contract is unknown.")

    for i, server in enumerate(doc.get("servers") or []):
        url = str((server or {}).get("url", ""))
        if url.startswith("http://") and not any(h in url for h in ("localhost", "127.0.0.1", "[::1]")):
            add("API-PLAINTEXT-SERVER", f"/servers/{i}/url", "A server URL uses http:// for a non-local host.")

    scheme_defs = ((doc.get("components") or {}).get("securitySchemes") or doc.get("securityDefinitions") or {})
    if not isinstance(scheme_defs, dict):
        scheme_defs = {}
    for name, scheme in sorted(scheme_defs.items()):
        if not isinstance(scheme, dict):
            continue
        ptr = f"/components/securitySchemes/{_esc(name)}"
        if scheme.get("type") == "apiKey" and scheme.get("in") == "query":
            add("API-APIKEY-IN-QUERY", ptr, f"Scheme '{name}' reads the API key from the query string.")
        if scheme.get("type") == "http" and str(scheme.get("scheme", "")).lower() == "basic":
            add("API-BASIC-AUTH", ptr, f"Scheme '{name}' uses HTTP Basic authentication.")
        if scheme.get("type") == "oauth2" and "implicit" in (scheme.get("flows") or {}):
            add("API-OAUTH-IMPLICIT", ptr, f"Scheme '{name}' offers the implicit flow.")

    schemes = set(scheme_defs.keys())
    root_security = doc.get("security")
    for route, item in sorted((doc.get("paths") or {}).items()):
        if not isinstance(item, dict):
            continue
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            pointer = f"/paths/{_esc(route)}/{method}"
            label = f"{method.upper()} {route}"
            reqs = effective_security(root_security, op)
            public = bool(op.get("x-public"))
            expected = any(fnmatch.fnmatchcase(route, pat) for pat in expect_auth)
            operations.append({"operation": label, "declared_security": describe(reqs), "public": public,
                               "expected_auth": expected})
            for req in reqs:
                for name in (req or {}):
                    if name not in schemes:
                        add("API-UNDEFINED-SCHEME", pointer, f"{label} requires scheme '{name}', which is not defined.")
            # Protected only if every alternative names at least one *defined* scheme: an
            # undefined scheme protects nothing, and an empty alternative allows anonymous calls.
            protected = bool(reqs) and all(r and all(n in schemes for n in r) for r in reqs)
            operations[-1]["protected"] = protected
            if expected and not protected:
                add("API-EXPECTED-AUTH-MISSING", pointer,
                    f"{label} is listed as needing authentication but declares {describe(reqs)}.",
                    {"declared_security": describe(reqs)})
            elif not reqs and method in MUTATING and not public:
                why = "security: [] removes the inherited requirement" if "security" in op else "no root or operation security"
                add("API-NO-AUTH-MUTATION", pointer, f"{label} declares no authentication ({why}).",
                    {"declared_security": "none"})
            elif reqs and any(not r for r in reqs) and not public:
                add("API-ANONYMOUS-ALTERNATIVE", pointer,
                    f"{label} accepts {describe(reqs)}; the anonymous alternative makes authentication optional.",
                    {"declared_security": describe(reqs)})
            responses = op.get("responses")
            if not responses:
                add("API-MISSING-RESPONSES", pointer, f"{label} declares no responses.")
            elif protected:
                codes = {str(c) for c in responses}
                if not codes & {"401", "403", "4XX", "default"}:
                    add("API-NO-AUTH-ERRORS", pointer, f"{label} is protected but documents no 401 or 403 response.")
    return found, operations, unresolved


def _expectations(view: SnapshotView) -> dict | None:
    if EXPECTATIONS_FILE not in view.assets:
        return None
    try:
        data = json.loads(view.read_text(EXPECTATIONS_FILE))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def run(view: SnapshotView, ctx: dict) -> AdapterResult:
    result = AdapterResult(adapter=NAME, adapter_version=VERSION)
    expectations = _expectations(view)
    for asset in sorted(view.by_language("yaml", "json"), key=lambda a: a.path):
        if asset.path.endswith(("package-lock.json", "package.json", ".zap.json")) or asset.path == EXPECTATIONS_FILE:
            continue
        try:
            text = view.read_text(asset.path)
            if "openapi" not in text[:2000]:
                continue
            doc = load_document(asset.path, text)
        except Exception:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="failed", reason="unparseable-spec"))
            continue
        if not isinstance(doc, dict) or "openapi" not in doc:
            continue
        version = str(doc.get("openapi"))
        evidence, operations, unresolved = inspect(asset.path, doc, expectations)
        result.evidence.extend(evidence)
        if not (version.startswith("3.0.") or version.startswith("3.1.")):
            state, reason = "partial", f"unsupported OpenAPI version {version[:20]}"
        elif unresolved:
            state, reason = "partial", f"{len(operations)} operations, {unresolved} unresolved references"
        else:
            state, reason = "scanned", f"{len(operations)} operations"
        result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state=state, reason=reason))
    return result
