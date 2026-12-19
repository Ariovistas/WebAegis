"""Built-in static checks for Python and JavaScript/TypeScript (plan capability C004).

The full plan pins Semgrep CE with a reviewed rule bundle. WebAegis ships an original,
curated rule set so the evidence model works with no external binaries:

* Python files are parsed with the standard ``ast`` module (no code is executed).
* JavaScript/TypeScript files are matched with conservative line patterns after
  comments and string contents that cannot matter are blanked, so those rules carry
  *medium* confidence at most.

Every rule has labeled positive and negative fixtures under ``rules/fixtures`` and is
measured for precision and recall by ``webaegis evaluate`` (plan experiment E03).
Findings are pattern matches, not proof of exploitability; no data-flow analysis is claimed.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass

from ..contract import AdapterResult, Coverage, Evidence, SourceLocator
from ..snapshot import SnapshotView

NAME = "static"
VERSION = "1.0.0"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    confidence: str
    cwe: str | None
    remediation: str
    language: str
    asvs: str | None = None      # OWASP ASVS 4.0.3 requirement (proposed mapping, needs review)
    owasp: str | None = None     # OWASP Top 10 2021 category


_R = Rule
RULES = {
    r.id: r
    for r in [
        # ---- Python (ast) ----
        _R("PY-EVAL", "Dynamic code evaluation", "high", "high", "CWE-95",
           "Avoid eval/exec on data. Parse the input with a strict parser (for example ast.literal_eval or json.loads).",
           "python", "V5.2.4", "A03"),
        _R("PY-SHELL-INJECTION", "Command run through a shell", "high", "high", "CWE-78",
           "Pass an argument list to subprocess with shell=False and validate inputs; avoid os.system.",
           "python", "V5.3.8", "A03"),
        _R("PY-UNSAFE-DESERIALIZE", "Unsafe deserialization", "high", "high", "CWE-502",
           "Use yaml.safe_load or a SafeLoader; never unpickle data from outside the process.",
           "python", "V5.5.3", "A08"),
        _R("PY-SQL-STRING", "SQL built from strings", "high", "medium", "CWE-89",
           "Use parameterized queries (placeholders plus a parameters tuple) instead of formatting SQL.",
           "python", "V5.3.4", "A03"),
        _R("PY-SSTI", "Template rendered from a built string", "high", "medium", "CWE-1336",
           "Render fixed template files and pass data as context variables; never build template source from input.",
           "python", "V5.2.5", "A03"),
        _R("PY-DEBUG-MODE", "Debug mode enabled in app.run", "medium", "high", "CWE-489",
           "Read debug from configuration and keep it off outside local development.",
           "python", "V14.3.2", "A05"),
        _R("PY-TLS-VERIFY-OFF", "TLS certificate verification disabled", "medium", "high", "CWE-295",
           "Keep verify=True (the default) or point verify at a trusted CA bundle.",
           "python", "V9.2.1", "A02"),
        _R("PY-JWT-NO-VERIFY", "JWT decoded without verifying its signature", "high", "high", "CWE-347",
           "Always verify the signature and pin the expected algorithms when decoding tokens.",
           "python", "V3.5.3", "A07"),
        _R("PY-XML-UNSAFE", "XML parsed with a parser that may resolve entities", "medium", "medium", "CWE-611",
           "Parse untrusted XML with defusedxml, or disable entity resolution and DTD loading.",
           "python", "V5.5.2", "A05"),
        _R("PY-WEAK-HASH", "Weak hash algorithm", "low", "medium", "CWE-328",
           "Use SHA-256 or better; for passwords use a password hashing function such as argon2 or bcrypt.",
           "python", "V6.2.5", "A02"),
        _R("PY-INSECURE-RANDOM", "Non-cryptographic random used for a secret value", "medium", "medium", "CWE-330",
           "Use the secrets module (secrets.token_urlsafe, secrets.choice) for tokens, codes and passwords.",
           "python", "V6.3.1", "A02"),
        _R("PY-TEMPFILE-MKTEMP", "Race-prone temporary file name", "low", "high", "CWE-377",
           "Use tempfile.mkstemp or NamedTemporaryFile, which create the file atomically.",
           "python", None, "A01"),
        _R("PY-HARDCODED-SECRET-KEY", "Framework secret key set to a literal", "medium", "medium", "CWE-798",
           "Load the secret key from the environment or a secret manager and rotate the committed value.",
           "python", "V2.10.4", "A07"),
        _R("PY-OPEN-REDIRECT", "Redirect target taken from the request", "medium", "medium", "CWE-601",
           "Redirect only to relative paths or to destinations on an allow list.",
           "python", "V5.1.5", "A01"),
        _R("PY-PATH-FROM-REQUEST", "File path built from request data", "medium", "low", "CWE-22",
           "Map user input to known file names, or resolve the path and check it stays inside a base folder.",
           "python", "V12.3.1", "A01"),
        _R("PY-CORS-WILDCARD-CREDENTIALS", "CORS allows any origin together with credentials", "medium", "high",
           "CWE-942", "List the exact trusted origins when credentials are allowed.",
           "python", "V14.5.3", "A05"),
        _R("PY-BIND-ALL-INTERFACES", "Development server bound to all interfaces", "low", "medium", "CWE-1327",
           "Bind development servers to 127.0.0.1 and put production behind a reverse proxy.",
           "python", None, "A05"),
        _R("PY-REQUESTS-NO-TIMEOUT", "HTTP request without a timeout", "low", "medium", "CWE-400",
           "Pass timeout= to every requests call so a slow peer cannot hang a worker.",
           "python", None, "A05"),
        # ---- JavaScript / TypeScript (line patterns) ----
        _R("JS-EVAL", "Dynamic code evaluation", "high", "medium", "CWE-95",
           "Avoid eval and new Function; parse data with JSON.parse.", "javascript", "V5.2.4", "A03"),
        _R("JS-STRING-TIMER", "Timer called with a code string", "medium", "medium", "CWE-95",
           "Pass a function to setTimeout/setInterval, never a string.", "javascript", "V5.2.4", "A03"),
        _R("JS-INNERHTML", "Unescaped HTML assignment", "medium", "medium", "CWE-79",
           "Use textContent, or sanitize HTML with a maintained sanitizer before inserting it.",
           "javascript", "V5.3.3", "A03"),
        _R("JS-DANGEROUSLY-SET-HTML", "React dangerouslySetInnerHTML", "medium", "medium", "CWE-79",
           "Render text through JSX, or sanitize the HTML with a maintained sanitizer first.",
           "javascript", "V5.3.3", "A03"),
        _R("JS-CHILD-PROCESS-EXEC", "Command run through a shell", "high", "medium", "CWE-78",
           "Use execFile/spawn with an argument array instead of exec with a built string.",
           "javascript", "V5.3.8", "A03"),
        _R("JS-SQL-TEMPLATE", "SQL built from a template or concatenated string", "high", "medium", "CWE-89",
           "Use placeholders and a parameters array with your database driver.", "javascript", "V5.3.4", "A03"),
        _R("JS-JWT-NONE-ALG", "JWT verification accepts the 'none' algorithm", "high", "medium", "CWE-347",
           "Pin the expected signing algorithms (for example ['RS256']) and never allow 'none'.",
           "javascript", "V3.5.3", "A07"),
        _R("JS-INSECURE-RANDOM", "Math.random used for a secret value", "medium", "low", "CWE-330",
           "Use crypto.randomBytes or crypto.getRandomValues for tokens, codes and passwords.",
           "javascript", "V6.3.1", "A02"),
        _R("JS-TLS-REJECT-UNAUTHORIZED", "TLS certificate verification disabled", "medium", "high", "CWE-295",
           "Keep rejectUnauthorized true and never set NODE_TLS_REJECT_UNAUTHORIZED=0.",
           "javascript", "V9.2.1", "A02"),
        _R("JS-COOKIE-NO-HTTPONLY", "Cookie explicitly set without HttpOnly", "medium", "medium", "CWE-1004",
           "Set httpOnly: true on session cookies so page scripts cannot read them.",
           "javascript", "V3.4.2", "A05"),
        _R("JS-CORS-WILDCARD-CREDENTIALS", "CORS allows any origin together with credentials", "medium", "medium",
           "CWE-942", "List the exact trusted origins when credentials are allowed.",
           "javascript", "V14.5.3", "A05"),
        _R("JS-OPEN-REDIRECT", "Redirect target taken from the request", "medium", "medium", "CWE-601",
           "Redirect only to relative paths or to destinations on an allow list.", "javascript", "V5.1.5", "A01"),
        _R("JS-PATH-FROM-REQUEST", "File path built from request data", "medium", "low", "CWE-22",
           "Map user input to known file names, or resolve the path and check it stays inside a base folder.",
           "javascript", "V12.3.1", "A01"),
        _R("JS-POSTMESSAGE-WILDCARD", "postMessage sent to any origin", "low", "medium", "CWE-345",
           "Pass the exact target origin instead of '*'.", "javascript", None, "A01"),
    ]
}


def _evidence(rule_id: str, path: str, line: int, end_line: int | None = None, column: int | None = None,
              detail: str = "", line_fingerprint: str = "") -> Evidence:
    rule = RULES[rule_id]
    meta = {"remediation": rule.remediation, "line_fingerprint": line_fingerprint}
    if rule.asvs:
        meta["asvs"] = rule.asvs
    if rule.owasp:
        meta["owasp"] = rule.owasp
    return Evidence(
        adapter=NAME, adapter_version=VERSION, rule_id=rule.id, title=rule.title,
        message=(detail or rule.title)[:500], severity=rule.severity, confidence=rule.confidence, cwe=rule.cwe,
        locator=SourceLocator(path=path, start_line=line, end_line=end_line or line, start_column=column),
        meta=meta,
    )


# --- Python helpers -------------------------------------------------------------------------
def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _kw(call: ast.Call, name: str):
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_true(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_built_string(node) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _mentions_request(node) -> bool:
    return any(isinstance(n, ast.Name) and n.id == "request" for n in ast.walk(node))


def _str_const(node) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


_SECRET_NAME = re.compile(r"(?i)(token|secret|passw|otp|nonce|api_?key|reset_?code|session_?id)")
_RANDOM_FUNCS = {"random.random", "random.randint", "random.choice", "random.choices", "random.getrandbits",
                 "random.randrange", "random.sample"}
_XML_UNSAFE = {"xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring", "ElementTree.parse",
               "ElementTree.fromstring", "ET.parse", "ET.fromstring", "xml.dom.minidom.parse",
               "xml.dom.minidom.parseString", "minidom.parseString", "minidom.parse", "xml.sax.parse",
               "xml.sax.parseString", "lxml.etree.parse", "lxml.etree.fromstring", "etree.fromstring", "etree.parse"}
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "request"}


def _line_key(lines: list[str], lineno: int) -> str:
    """Short hash of the whitespace-normalized line, used for stable identity across line shifts.

    Only the hash is kept; the source text itself is never stored.
    """
    text = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
    return hashlib.sha256(" ".join(text.split()).encode()).hexdigest()[:16]


def scan_python(path: str, text: str) -> list[Evidence]:
    tree = ast.parse(text, filename=path)
    lines = text.splitlines()
    found: list[Evidence] = []
    seen: set[tuple[str, int]] = set()

    def add(rule_id: str, node: ast.AST, detail: str) -> None:
        key = (rule_id, node.lineno)
        if key in seen:
            return
        seen.add(key)
        found.append(_evidence(rule_id, path, node.lineno, getattr(node, "end_lineno", None),
                               node.col_offset + 1, detail, _line_key(lines, node.lineno)))

    # Names bound to defusedxml are safe XML parsers, whatever they are called locally.
    safe_xml = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            safe_xml |= {(a.asname or a.name).split(".")[0] for a in node.names if a.name.startswith("defusedxml")}
        elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("defusedxml"):
            safe_xml |= {a.asname or a.name for a in node.names}

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            _check_assign(node, add)
            continue
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func)
        short = name.rsplit(".", 1)[-1]
        if name in ("eval", "exec"):
            add("PY-EVAL", node, f"{name}() evaluates a string as Python code.")
        elif name in ("os.system", "os.popen"):
            add("PY-SHELL-INJECTION", node, f"{name}() runs its argument through a shell.")
        elif name.startswith("subprocess.") and _is_true(_kw(node, "shell")):
            add("PY-SHELL-INJECTION", node, f"{name}(..., shell=True) runs a command through a shell.")
        elif name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads"):
            add("PY-UNSAFE-DESERIALIZE", node, f"{name}() can run code while loading data.")
        elif name in ("yaml.load", "yaml.unsafe_load", "yaml.full_load", "yaml.load_all"):
            loader = _kw(node, "Loader")
            if loader is None and len(node.args) > 1:
                loader = node.args[1]
            safe = loader is not None and "Safe" in _dotted(loader)
            if name in ("yaml.unsafe_load", "yaml.full_load") or not safe:
                add("PY-UNSAFE-DESERIALIZE", node, f"{name}() without SafeLoader can construct arbitrary objects.")
        elif short in ("execute", "executemany", "executescript") and node.args and _is_built_string(node.args[0]):
            add("PY-SQL-STRING", node, "Query text is built with string formatting or concatenation.")
        elif short == "render_template_string" and node.args and (
                _is_built_string(node.args[0]) or _mentions_request(node.args[0])):
            add("PY-SSTI", node, "Template source is built from data before rendering.")
        elif name.endswith("jwt.decode"):
            opts = _kw(node, "options")
            no_verify = _is_false(_kw(node, "verify"))
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values, strict=False):
                    if _str_const(k) == "verify_signature" and _is_false(v):
                        no_verify = True
            if no_verify:
                add("PY-JWT-NO-VERIFY", node, "jwt.decode() is told not to verify the signature.")
        elif short == "run" and _is_true(_kw(node, "debug")):
            add("PY-DEBUG-MODE", node, "app.run(debug=True) enables the interactive debugger.")
        elif _is_false(_kw(node, "verify")):
            add("PY-TLS-VERIFY-OFF", node, f"{name or 'call'}(verify=False) skips certificate checks.")
        elif name in ("hashlib.md5", "hashlib.sha1") or (
            name == "hashlib.new" and node.args and str(_str_const(node.args[0]) or "").lower() in ("md5", "sha1")
        ):
            if not _is_false(_kw(node, "usedforsecurity")):
                add("PY-WEAK-HASH", node, f"{name}() uses a hash that is broken for security purposes.")
        elif name in _XML_UNSAFE and name.split(".")[0] not in safe_xml:
            add("PY-XML-UNSAFE", node, f"{name}() may resolve external entities; use defusedxml for untrusted XML.")
        elif name == "tempfile.mktemp":
            add("PY-TEMPFILE-MKTEMP", node, "tempfile.mktemp() returns a name another process can claim first.")
        elif short in ("redirect", "RedirectResponse") and node.args and _mentions_request(node.args[0]) and \
                not (isinstance(node.args[0], ast.Call) and _dotted(node.args[0].func).endswith("url_for")):
            add("PY-OPEN-REDIRECT", node, "The redirect destination comes from request data.")
        elif name in ("open", "send_file", "send_from_directory", "FileResponse") and node.args and \
                _mentions_request(node.args[-1] if name == "send_from_directory" else node.args[0]):
            add("PY-PATH-FROM-REQUEST", node, f"{name}() opens a path that includes request data.")
        elif short in ("CORS", "add_middleware") and _cors_wildcard_with_credentials(node):
            add("PY-CORS-WILDCARD-CREDENTIALS", node, "CORS allows '*' origins while also allowing credentials.")
        if short == "run" and _str_const(_kw(node, "host")) == "0.0.0.0":
            add("PY-BIND-ALL-INTERFACES", node, "The server listens on every network interface.")
        if name.startswith("requests.") and short in _HTTP_VERBS and _kw(node, "timeout") is None:
            add("PY-REQUESTS-NO-TIMEOUT", node, f"{name}() has no timeout.")
    found.sort(key=lambda e: (e.locator.start_line, e.rule_id))
    return found


def _check_assign(node: ast.Assign, add) -> None:
    value = node.value
    for target in node.targets:
        tname = ""
        if isinstance(target, ast.Name):
            tname = target.id
        elif isinstance(target, ast.Attribute):
            tname = target.attr
        elif isinstance(target, ast.Subscript):
            tname = _str_const(target.slice) or ""
        if not tname:
            continue
        if isinstance(value, ast.Call) and _dotted(value.func) in _RANDOM_FUNCS and _SECRET_NAME.search(tname):
            add("PY-INSECURE-RANDOM", node, f"{tname} is generated with the random module, which is predictable.")
        if tname in ("SECRET_KEY", "secret_key", "JWT_SECRET_KEY") and _str_const(value) is not None:
            literal = _str_const(value) or ""
            if literal and not literal.startswith(("${", "%(")):
                add("PY-HARDCODED-SECRET-KEY", node, f"{tname} is a string literal in source code (value not stored).")


def _cors_wildcard_with_credentials(node: ast.Call) -> bool:
    origins = _kw(node, "origins") or _kw(node, "allow_origins")
    creds = _kw(node, "supports_credentials") or _kw(node, "allow_credentials")
    if not _is_true(creds) or origins is None:
        return False
    if _str_const(origins) == "*":
        return True
    return isinstance(origins, (ast.List, ast.Tuple)) and any(_str_const(e) == "*" for e in origins.elts)


# --- JavaScript ------------------------------------------------------------------------------
_JS_COMMENT = re.compile(r"/\*.*?\*/|(?<![:\\'\"])//[^\n]*", re.S)
_SECRETISH = r"(?:token|secret|passw|otp|nonce|apikey|api_key|resetcode|sessionid)"
_JS_PATTERNS = [
    ("JS-EVAL", re.compile(r"(?<![\w.$])eval\s*\(|new\s+Function\s*\("), "eval/new Function evaluates a string as code."),
    ("JS-STRING-TIMER", re.compile(r"(?<![\w.$])set(?:Timeout|Interval)\s*\(\s*(?:['\"`])"),
     "A timer is given a string, which is evaluated as code."),
    ("JS-INNERHTML", re.compile(r"\.(innerHTML|outerHTML)\s*\+?=(?!=)|document\.write(?:ln)?\s*\(|"
                                r"\.insertAdjacentHTML\s*\("),
     "HTML is written into the page without escaping."),
    ("JS-DANGEROUSLY-SET-HTML", re.compile(r"dangerouslySetInnerHTML\s*=?\s*\{?\s*\{?\s*__html"),
     "dangerouslySetInnerHTML inserts raw HTML."),
    ("JS-CHILD-PROCESS-EXEC", re.compile(r"(?<![\w.$])(exec|execSync)\s*\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"),
     "A shell command string is built from variables."),
    ("JS-SQL-TEMPLATE", re.compile(
        r"\.(query|execute|raw|run|all|get)\s*\(\s*(`\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b[^`]*\$\{|"
        r"['\"]\s*(SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*\+)", re.I),
     "SQL text is built from variables."),
    ("JS-JWT-NONE-ALG", re.compile(r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]", re.I),
     "Token verification lists the 'none' algorithm."),
    ("JS-INSECURE-RANDOM", re.compile(r"(?i)" + _SECRETISH + r"\w*\s*[:=][^;\n]*Math\.random\s*\("),
     "A secret-looking value is built with Math.random(), which is predictable."),
    ("JS-TLS-REJECT-UNAUTHORIZED", re.compile(
        r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*\]?\s*=\s*['\"]?0"),
     "TLS certificate checks are turned off."),
    ("JS-COOKIE-NO-HTTPONLY", re.compile(r"httpOnly\s*:\s*false"),
     "A cookie is set with httpOnly: false."),
    ("JS-CORS-WILDCARD-CREDENTIALS", re.compile(
        r"origin\s*:\s*(['\"]\*['\"]|true)[^}\n]*credentials\s*:\s*true|credentials\s*:\s*true[^}\n]*origin\s*:\s*['\"]\*['\"]"),
     "CORS allows any origin while also allowing credentials."),
    ("JS-OPEN-REDIRECT", re.compile(r"\.redirect\s*\(\s*(\d{3}\s*,\s*)?req\.(query|params|body)\b"),
     "The redirect destination comes from request data."),
    ("JS-PATH-FROM-REQUEST", re.compile(
        r"(readFile|readFileSync|createReadStream|sendFile|unlink|unlinkSync)\s*\([^)]*req\.(query|params|body)\b"),
     "A file path includes request data."),
    ("JS-POSTMESSAGE-WILDCARD", re.compile(r"\.postMessage\s*\([^)]*,\s*['\"]\*['\"]\s*\)"),
     "postMessage targets any origin."),
]


def _blank_comments(text: str) -> str:
    # Keep newlines so line numbers stay correct.
    return _JS_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def scan_javascript(path: str, text: str) -> list[Evidence]:
    cleaned = _blank_comments(text)
    original = text.splitlines()
    found = []
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        for rule_id, pattern, detail in _JS_PATTERNS:
            m = pattern.search(line)
            if m:
                found.append(_evidence(rule_id, path, lineno, column=m.start() + 1, detail=detail,
                                       line_fingerprint=_line_key(original, lineno)))
    return found


def run(view: SnapshotView, ctx: dict) -> AdapterResult:
    result = AdapterResult(adapter=NAME, adapter_version=VERSION)
    for asset in sorted(view.by_language("python", "javascript", "typescript"), key=lambda a: a.path):
        try:
            text = view.read_text(asset.path)
            if asset.language == "python":
                result.evidence.extend(scan_python(asset.path, text))
            else:
                result.evidence.extend(scan_javascript(asset.path, text))
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="scanned"))
        except SyntaxError:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="failed", reason="parse-error"))
        except Exception:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="failed", reason="adapter-error"))
    return result
