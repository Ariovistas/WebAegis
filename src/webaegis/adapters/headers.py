"""HTTP response header and cookie observations (plan capability C008).

Reads *recorded* responses from files in the snapshot (``webaegis_recording`` JSON).
It never sends a request. Advice is conditional, as the plan requires:

* HSTS is only checked when the recording says the exchange used HTTPS; if the
  transport is unknown the result is "unknown", not a pass or a fail;
* ``Content-Security-Policy-Report-Only`` does not count as an enforcing policy;
* framing checks apply to HTML responses only;
* cookie values are never stored, only the cookie name and its attributes.
"""

from __future__ import annotations

import json
import re

from ..contract import AdapterResult, Coverage, Evidence, HttpLocator
from ..snapshot import SnapshotView

NAME = "headers"
VERSION = "1.0.0"
MAX_EXCHANGES = 2_000
MAX_HEADER_VALUE = 8_192
MIN_HSTS_SECONDS = 15_552_000  # 180 days

RULES = {
    "HTTP-NO-CSP": ("No enforcing Content-Security-Policy", "medium", "high", "CWE-1021",
                    "Send an enforcing Content-Security-Policy; Report-Only is useful while tuning but enforces nothing."),
    "HTTP-CSP-UNSAFE": ("Content-Security-Policy allows unsafe script sources", "medium", "high", "CWE-79",
                        "Remove 'unsafe-inline', 'unsafe-eval' and wildcards from script-src; use nonces or hashes."),
    "HTTP-NO-HSTS": ("HTTPS response without Strict-Transport-Security", "medium", "high", "CWE-319",
                     "Send Strict-Transport-Security with a max-age of at least 180 days."),
    "HTTP-HSTS-SHORT": ("Strict-Transport-Security max-age is short", "low", "high", "CWE-319",
                        "Raise max-age to at least 15552000 seconds (180 days)."),
    "HTTP-NO-FRAME-PROTECTION": ("HTML response can be framed by other sites", "medium", "medium", "CWE-1021",
                                 "Send CSP frame-ancestors 'self' (or 'none'), or X-Frame-Options: DENY."),
    "HTTP-NO-NOSNIFF": ("Missing X-Content-Type-Options: nosniff", "low", "high", None,
                        "Send X-Content-Type-Options: nosniff."),
    "HTTP-COOKIE-FLAGS": ("Cookie is missing protective attributes", "medium", "high", "CWE-614",
                          "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies."),
    "HTTP-COOKIE-SAMESITE-NONE": ("SameSite=None cookie without Secure", "medium", "high", "CWE-1275",
                                  "Browsers reject SameSite=None without Secure; add Secure or use Lax."),
    "HTTP-CSP-NO-FALLBACK": ("CSP has neither default-src nor script-src", "low", "high", "CWE-1021",
                             "Add default-src 'self' so resource types without their own directive are restricted."),
    "HTTP-CSP-MULTIPLE": ("Several enforcing CSP headers", "info", "high", None,
                          "Browsers apply every policy (the strictest wins per request); merge them into one header."),
    "HTTP-CORS-WILDCARD-CREDENTIALS": ("CORS allows any origin with credentials", "medium", "high", "CWE-942",
                                       "Reflect only origins on an allow list when credentials are allowed."),
    "HTTP-VERSION-DISCLOSURE": ("Response reveals software versions", "low", "high", "CWE-200",
                                "Remove version numbers from Server and X-Powered-By headers."),
    "HTTP-NO-REFERRER-POLICY": ("HTML response without Referrer-Policy", "info", "high", None,
                                "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter)."),
    "HTTP-AUTH-RESPONSE-CACHEABLE": ("Authenticated response may be cached", "low", "medium", "CWE-525",
                                     "Send Cache-Control: no-store (or private) on responses to signed-in requests."),
}

ASVS = {"HTTP-NO-CSP": "V14.4.3", "HTTP-CSP-UNSAFE": "V14.4.3", "HTTP-CSP-NO-FALLBACK": "V14.4.3",
        "HTTP-NO-HSTS": "V14.4.5", "HTTP-HSTS-SHORT": "V14.4.5", "HTTP-NO-FRAME-PROTECTION": "V14.4.7",
        "HTTP-NO-NOSNIFF": "V14.4.4", "HTTP-COOKIE-FLAGS": "V3.4.1", "HTTP-COOKIE-SAMESITE-NONE": "V3.4.3",
        "HTTP-CORS-WILDCARD-CREDENTIALS": "V14.5.3", "HTTP-VERSION-DISCLOSURE": "V14.3.3",
        "HTTP-NO-REFERRER-POLICY": "V14.4.6", "HTTP-AUTH-RESPONSE-CACHEABLE": "V8.2.1"}
_VERSIONISH = re.compile(r"\d+\.\d+")


def _headers(pairs) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, value in pairs:
        value = str(value)
        if len(value) > MAX_HEADER_VALUE:
            raise ValueError("header value too long")
        out.setdefault(str(name).strip().lower(), []).append(value)
    return out


def _csp_directives(policy: str) -> dict[str, list[str]]:
    directives = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives.setdefault(tokens[0].lower(), tokens[1:])
    return directives


def _cookie(header_value: str) -> tuple[str, set[str]]:
    first, *attrs = [p.strip() for p in header_value.split(";")]
    name = first.split("=", 1)[0].strip()
    names = {a.split("=", 1)[0].strip().lower() for a in attrs if a}
    return re.sub(r"[^A-Za-z0-9_.-]", "", name)[:64] or "(unnamed)", names


def inspect(path: str, recording: dict) -> tuple[list[Evidence], int]:
    found: list[Evidence] = []
    unknown_transport = 0
    exchanges = recording.get("exchanges", [])
    if not isinstance(exchanges, list) or len(exchanges) > MAX_EXCHANGES:
        raise ValueError("too many exchanges")
    for ex in exchanges:
        label = str(ex.get("label", "response"))[:120]
        h = _headers(ex.get("response_headers", []))
        scheme = ex.get("url_scheme")
        is_html = "text/html" in str(ex.get("content_type") or ";".join(h.get("content-type", [])))

        def add(rule_id: str, message: str, header: str | None = None, extra: dict | None = None,
                label: str = label) -> None:
            title, severity, confidence, cwe, remediation = RULES[rule_id]
            found.append(Evidence(
                adapter=NAME, adapter_version=VERSION, rule_id=rule_id, title=title, message=message[:500],
                severity=severity, confidence=confidence, cwe=cwe,
                locator=HttpLocator(recording=path, exchange=label, header=header),
                meta={"remediation": remediation, **({"asvs": ASVS[rule_id]} if rule_id in ASVS else {}),
                      **(extra or {})},
            ))

        csp_list = h.get("content-security-policy", [])
        enforced = [_csp_directives(p) for p in csp_list]
        if is_html and not enforced:
            note = " A Report-Only policy is present but does not enforce anything." if "content-security-policy-report-only" in h else ""
            add("HTTP-NO-CSP", f"{label} returns HTML without an enforcing CSP.{note}", "content-security-policy")
        if len(enforced) > 1:
            add("HTTP-CSP-MULTIPLE", f"{label} sends {len(enforced)} enforcing policies; all of them apply.",
                "content-security-policy")
        for d in enforced:
            script = d.get("script-src", d.get("default-src", []))
            bad = [t for t in script if t.lower() in ("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:", "https:")]
            if "'unsafe-inline'" in [t.lower() for t in script] and any(
                    t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in script):
                bad = [t for t in bad if t.lower() != "'unsafe-inline'"]  # ignored by CSP2+ browsers
            if bad:
                add("HTTP-CSP-UNSAFE", f"{label} CSP script sources allow {', '.join(bad)}.", "content-security-policy")
            if "default-src" not in d and "script-src" not in d:
                add("HTTP-CSP-NO-FALLBACK", f"{label} CSP has no default-src or script-src.", "content-security-policy")

        if scheme == "https":
            hsts = h.get("strict-transport-security", [])
            if not hsts:
                add("HTTP-NO-HSTS", f"{label} was served over HTTPS without HSTS.", "strict-transport-security")
            else:
                m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts[0], re.I)
                if not m or int(m.group(1)) < MIN_HSTS_SECONDS:
                    add("HTTP-HSTS-SHORT", f"{label} sends HSTS with max-age below 180 days.", "strict-transport-security")
        elif scheme is None:
            unknown_transport += 1

        if is_html:
            frame_ok = any("frame-ancestors" in d for d in enforced) or any(
                v.strip().upper() in ("DENY", "SAMEORIGIN") for v in h.get("x-frame-options", []))
            if not frame_ok:
                add("HTTP-NO-FRAME-PROTECTION", f"{label} has no frame-ancestors or X-Frame-Options.", "x-frame-options")
        if not any(v.strip().lower() == "nosniff" for v in h.get("x-content-type-options", [])):
            add("HTTP-NO-NOSNIFF", f"{label} lacks X-Content-Type-Options: nosniff.", "x-content-type-options")

        if is_html and "referrer-policy" not in h:
            add("HTTP-NO-REFERRER-POLICY", f"{label} has no Referrer-Policy.", "referrer-policy")
        acao = [v.strip() for v in h.get("access-control-allow-origin", [])]
        acac = [v.strip().lower() for v in h.get("access-control-allow-credentials", [])]
        if "*" in acao and "true" in acac:
            add("HTTP-CORS-WILDCARD-CREDENTIALS", f"{label} allows any origin and credentials.",
                "access-control-allow-origin")
        for header in ("server", "x-powered-by", "x-aspnet-version"):
            if any(_VERSIONISH.search(v) for v in h.get(header, [])):
                add("HTTP-VERSION-DISCLOSURE", f"{label} {header} header includes a version number.", header)
        if ex.get("request_authenticated"):
            cc = ",".join(h.get("cache-control", [])).lower()
            if "no-store" not in cc and "private" not in cc:
                add("HTTP-AUTH-RESPONSE-CACHEABLE", f"{label} answers a signed-in request without no-store or private.",
                    "cache-control")

        for value in h.get("set-cookie", []):
            name, attrs = _cookie(value)
            samesite = re.search(r"(?i);\s*samesite\s*=\s*none", value)
            if samesite and "secure" not in attrs:
                add("HTTP-COOKIE-SAMESITE-NONE", f"{label} sets cookie '{name}' with SameSite=None but no Secure.",
                    "set-cookie", {"cookie": name})
                continue
            missing = [a for a in ("secure", "httponly", "samesite") if a not in attrs and not (a == "secure" and scheme != "https")]
            if missing:
                pretty = {"secure": "Secure", "httponly": "HttpOnly", "samesite": "SameSite"}
                add("HTTP-COOKIE-FLAGS", f"{label} sets cookie '{name}' without {', '.join(pretty[m] for m in missing)}.",
                    "set-cookie", {"cookie": name})
    return found, unknown_transport


def run(view: SnapshotView, ctx: dict) -> AdapterResult:
    result = AdapterResult(adapter=NAME, adapter_version=VERSION)
    for asset in sorted(view.by_language("json"), key=lambda a: a.path):
        try:
            text = view.read_text(asset.path)
            if "webaegis_recording" not in text[:500]:
                continue
            recording = json.loads(text)
            evidence, unknown = inspect(asset.path, recording)
        except Exception:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="failed", reason="unparseable-recording"))
            continue
        result.evidence.extend(evidence)
        if unknown:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="partial",
                                            reason=f"{unknown} exchanges with unknown transport; HSTS not assessed"))
        else:
            result.coverage.append(Coverage(adapter=NAME, asset=asset.path, state="scanned",
                                            reason=f"{len(recording.get('exchanges', []))} exchanges"))
    return result
