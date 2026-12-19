# Rule catalog

WebAegis ships 86 rules across 6 checks. Generated from `webaegis rules --json`; every static rule has a labeled positive and a benign counterpart in `fixtures/rule-corpus/`.

## dependencies (1)

| Rule | Severity | Confidence | CWE | ASVS | Title |
|---|---|---|---|---|---|
| `<advisory id>` | from advisory | high | from advisory | V14.2.1 | Known affected package version |

## headers (14)

| Rule | Severity | Confidence | CWE | ASVS | Title |
|---|---|---|---|---|---|
| `HTTP-AUTH-RESPONSE-CACHEABLE` | low | medium | CWE-525 | V8.2.1 | Authenticated response may be cached |
| `HTTP-COOKIE-FLAGS` | medium | high | CWE-614 | V3.4.1 | Cookie is missing protective attributes |
| `HTTP-COOKIE-SAMESITE-NONE` | medium | high | CWE-1275 | V3.4.3 | SameSite=None cookie without Secure |
| `HTTP-CORS-WILDCARD-CREDENTIALS` | medium | high | CWE-942 | V14.5.3 | CORS allows any origin with credentials |
| `HTTP-CSP-MULTIPLE` | info | high |  |  | Several enforcing CSP headers |
| `HTTP-CSP-NO-FALLBACK` | low | high | CWE-1021 | V14.4.3 | CSP has neither default-src nor script-src |
| `HTTP-CSP-UNSAFE` | medium | high | CWE-79 | V14.4.3 | Content-Security-Policy allows unsafe script sources |
| `HTTP-HSTS-SHORT` | low | high | CWE-319 | V14.4.5 | Strict-Transport-Security max-age is short |
| `HTTP-NO-CSP` | medium | high | CWE-1021 | V14.4.3 | No enforcing Content-Security-Policy |
| `HTTP-NO-FRAME-PROTECTION` | medium | medium | CWE-1021 | V14.4.7 | HTML response can be framed by other sites |
| `HTTP-NO-HSTS` | medium | high | CWE-319 | V14.4.5 | HTTPS response without Strict-Transport-Security |
| `HTTP-NO-NOSNIFF` | low | high |  | V14.4.4 | Missing X-Content-Type-Options: nosniff |
| `HTTP-NO-REFERRER-POLICY` | info | high |  | V14.4.6 | HTML response without Referrer-Policy |
| `HTTP-VERSION-DISCLOSURE` | low | high | CWE-200 | V14.3.3 | Response reveals software versions |

## openapi (11)

| Rule | Severity | Confidence | CWE | ASVS | Title |
|---|---|---|---|---|---|
| `API-ANONYMOUS-ALTERNATIVE` | medium | high | CWE-287 |  | Authentication is optional |
| `API-APIKEY-IN-QUERY` | medium | high | CWE-598 |  | API key sent in the query string |
| `API-BASIC-AUTH` | low | high | CWE-522 |  | HTTP Basic authentication scheme |
| `API-EXPECTED-AUTH-MISSING` | high | high | CWE-306 |  | Operation expected to need authentication declares none |
| `API-MISSING-RESPONSES` | low | high |  |  | Operation declares no responses |
| `API-NO-AUTH-ERRORS` | low | medium |  |  | Protected operation declares no 401/403 response |
| `API-NO-AUTH-MUTATION` | high | high | CWE-306 |  | State-changing operation declares no authentication |
| `API-OAUTH-IMPLICIT` | medium | high | CWE-287 |  | OAuth implicit flow |
| `API-PLAINTEXT-SERVER` | medium | high | CWE-319 |  | Server URL uses plain HTTP |
| `API-UNDEFINED-SCHEME` | high | high | CWE-287 |  | Security requirement names an undefined scheme |
| `API-UNRESOLVED-REF` | info | high |  |  | Reference could not be resolved locally |

## passive (24)

| Rule | Severity | Confidence | CWE | ASVS | Title |
|---|---|---|---|---|---|
| `ZAP-10010` | from report | from report | CWE-1004 |  | Cookie without HttpOnly |
| `ZAP-10011` | from report | from report | CWE-614 |  | Cookie without Secure |
| `ZAP-10015` | from report | from report | CWE-525 |  | Cache-control directives |
| `ZAP-10017` | from report | from report | CWE-829 |  | Cross-domain script inclusion |
| `ZAP-10019` | from report | from report | CWE-345 |  | Content-Type header missing |
| `ZAP-10020` | from report | from report | CWE-1021 |  | Anti-clickjacking header missing |
| `ZAP-10021` | from report | from report | CWE-693 |  | X-Content-Type-Options missing |
| `ZAP-10023` | from report | from report | CWE-1295 |  | Debug error messages disclosed |
| `ZAP-10024` | from report | from report | CWE-598 |  | Sensitive information in URL |
| `ZAP-10027` | from report | from report | CWE-615 |  | Suspicious comments |
| `ZAP-10035` | from report | from report | CWE-319 |  | Strict-Transport-Security header |
| `ZAP-10036` | from report | from report | CWE-200 |  | Server header leaks version |
| `ZAP-10037` | from report | from report | CWE-200 |  | X-Powered-By leaks information |
| `ZAP-10038` | from report | from report | CWE-693 |  | Content Security Policy not set |
| `ZAP-10054` | from report | from report | CWE-1275 |  | Cookie without SameSite |
| `ZAP-10055` | from report | from report | CWE-693 |  | Content Security Policy weakness |
| `ZAP-10062` | from report | from report | CWE-359 |  | Personal information disclosed |
| `ZAP-10063` | from report | from report | CWE-693 |  | Permissions Policy not set |
| `ZAP-10096` | from report | from report | CWE-200 |  | Timestamp disclosure |
| `ZAP-10098` | from report | from report | CWE-264 |  | Cross-domain misconfiguration |
| `ZAP-10105` | from report | from report | CWE-287 |  | Weak authentication method |
| `ZAP-10202` | from report | from report | CWE-352 |  | Absence of anti-CSRF tokens |
| `ZAP-90022` | from report | from report | CWE-200 |  | Application error disclosure |
| `ZAP-90033` | from report | from report | CWE-565 |  | Loosely scoped cookie |

## secrets (4)

| Rule | Severity | Confidence | CWE | ASVS | Title |
|---|---|---|---|---|---|
| `SECRET-AWS-ACCESS-KEY-ID` | high | high | CWE-798 | V2.10.4 | Cloud access key ID |
| `SECRET-GENERIC-ASSIGNMENT` | high | medium | CWE-798 | V2.10.4 | Hard-coded secret |
| `SECRET-PRIVATE-KEY` | critical | high | CWE-798 | V2.10.4 | Private key block |
| `SECRET-URL-CREDENTIALS` | high | high | CWE-798 | V2.10.4 | Password embedded in a URL |

## static (32)

| Rule | Severity | Confidence | CWE | ASVS | Title |
|---|---|---|---|---|---|
| `JS-CHILD-PROCESS-EXEC` | high | medium | CWE-78 | V5.3.8 | Command run through a shell |
| `JS-COOKIE-NO-HTTPONLY` | medium | medium | CWE-1004 | V3.4.2 | Cookie explicitly set without HttpOnly |
| `JS-CORS-WILDCARD-CREDENTIALS` | medium | medium | CWE-942 | V14.5.3 | CORS allows any origin together with credentials |
| `JS-DANGEROUSLY-SET-HTML` | medium | medium | CWE-79 | V5.3.3 | React dangerouslySetInnerHTML |
| `JS-EVAL` | high | medium | CWE-95 | V5.2.4 | Dynamic code evaluation |
| `JS-INNERHTML` | medium | medium | CWE-79 | V5.3.3 | Unescaped HTML assignment |
| `JS-INSECURE-RANDOM` | medium | low | CWE-330 | V6.3.1 | Math.random used for a secret value |
| `JS-JWT-NONE-ALG` | high | medium | CWE-347 | V3.5.3 | JWT verification accepts the 'none' algorithm |
| `JS-OPEN-REDIRECT` | medium | medium | CWE-601 | V5.1.5 | Redirect target taken from the request |
| `JS-PATH-FROM-REQUEST` | medium | low | CWE-22 | V12.3.1 | File path built from request data |
| `JS-POSTMESSAGE-WILDCARD` | low | medium | CWE-345 |  | postMessage sent to any origin |
| `JS-SQL-TEMPLATE` | high | medium | CWE-89 | V5.3.4 | SQL built from a template or concatenated string |
| `JS-STRING-TIMER` | medium | medium | CWE-95 | V5.2.4 | Timer called with a code string |
| `JS-TLS-REJECT-UNAUTHORIZED` | medium | high | CWE-295 | V9.2.1 | TLS certificate verification disabled |
| `PY-BIND-ALL-INTERFACES` | low | medium | CWE-1327 |  | Development server bound to all interfaces |
| `PY-CORS-WILDCARD-CREDENTIALS` | medium | high | CWE-942 | V14.5.3 | CORS allows any origin together with credentials |
| `PY-DEBUG-MODE` | medium | high | CWE-489 | V14.3.2 | Debug mode enabled in app.run |
| `PY-EVAL` | high | high | CWE-95 | V5.2.4 | Dynamic code evaluation |
| `PY-HARDCODED-SECRET-KEY` | medium | medium | CWE-798 | V2.10.4 | Framework secret key set to a literal |
| `PY-INSECURE-RANDOM` | medium | medium | CWE-330 | V6.3.1 | Non-cryptographic random used for a secret value |
| `PY-JWT-NO-VERIFY` | high | high | CWE-347 | V3.5.3 | JWT decoded without verifying its signature |
| `PY-OPEN-REDIRECT` | medium | medium | CWE-601 | V5.1.5 | Redirect target taken from the request |
| `PY-PATH-FROM-REQUEST` | medium | low | CWE-22 | V12.3.1 | File path built from request data |
| `PY-REQUESTS-NO-TIMEOUT` | low | medium | CWE-400 |  | HTTP request without a timeout |
| `PY-SHELL-INJECTION` | high | high | CWE-78 | V5.3.8 | Command run through a shell |
| `PY-SQL-STRING` | high | medium | CWE-89 | V5.3.4 | SQL built from strings |
| `PY-SSTI` | high | medium | CWE-1336 | V5.2.5 | Template rendered from a built string |
| `PY-TEMPFILE-MKTEMP` | low | high | CWE-377 |  | Race-prone temporary file name |
| `PY-TLS-VERIFY-OFF` | medium | high | CWE-295 | V9.2.1 | TLS certificate verification disabled |
| `PY-UNSAFE-DESERIALIZE` | high | high | CWE-502 | V5.5.3 | Unsafe deserialization |
| `PY-WEAK-HASH` | low | medium | CWE-328 | V6.2.5 | Weak hash algorithm |
| `PY-XML-UNSAFE` | medium | medium | CWE-611 | V5.5.2 | XML parsed with a parser that may resolve entities |
