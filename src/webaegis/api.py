"""HTTP API and web UI (plan S04 API surface, C016, C017).

* Everything under ``/api/v1`` except ``/health`` and ``/auth/login`` needs a session.
  Browsers get an HttpOnly, SameSite=Strict cookie; scripts may ask for a bearer token.
* Every state-changing request made with the cookie must carry the session's CSRF token
  in ``X-CSRF-Token``. Requests with an ``Origin`` other than this server are refused.
* Requests for unknown Host names are refused (DNS-rebinding defence); bodies are capped.
* Roles come from the session, never from the request body.
* Runs are queued (HTTP 202) and executed by a background coordinator with isolated
  workers. ``Idempotency-Key`` makes run creation safe to retry; a full queue answers 429.
* Errors carry a short code and message, never scanner output or stack traces.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .adapters import PROFILE_DESCRIPTIONS, PROFILES, rule_catalog
from .auth import PERMISSIONS, Accounts, AuthError, Principal
from .contract import canonical_json
from .export import FORMATS
from .review import STATES, ReviewError
from .snapshot import SnapshotError
from .store import iso, utcnow
from .workspace import CapacityError, Conflict, NotFound, Workspace

STATIC = Path(__file__).parent / "static"
COOKIE = "webaegis_session"
MAX_BODY = 1024 * 1024
_REVIEW_STATUS = {"stale": 409, "denied": 403, "invalid": 422}
_AUTH_STATUS = {"unauthenticated": 401, "denied": 403, "throttled": 429, "invalid": 422}
_UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
_TRIAGE_PERMISSION = {"false_positive": "triage.suppress", "accepted_risk": "triage.suppress",
                      "verified_resolved": "triage.verify"}


# --- request bodies ------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=40)
    password: str = Field(min_length=1, max_length=200)
    want_token: bool = False


class ProjectRequest(BaseModel):
    name: str = Field(min_length=2, max_length=63)
    description: str = Field(default="", max_length=300)


class ScopeRequest(BaseModel):
    project: str = Field(max_length=63)
    root: str = Field(min_length=1, max_length=1024)
    purpose: str = Field(min_length=1, max_length=300)
    days: int = Field(default=30, ge=1, le=365)
    fixture_profile: str | None = Field(default=None, max_length=64)


class SnapshotRequest(BaseModel):
    project: str = Field(max_length=63)
    root: str = Field(min_length=1, max_length=1024)
    label: str | None = Field(default=None, max_length=120)


class RunRequest(BaseModel):
    snapshot_id: str = Field(max_length=40)
    profile: str = Field(default="default", max_length=40)


class DecisionRequest(BaseModel):
    state: str = Field(max_length=32)
    reason: str = Field(min_length=1, max_length=500)
    expires_at: str | None = Field(default=None, max_length=40)
    expected_revision: int
    comparison_id: str | None = Field(default=None, max_length=40)


class CompareRequest(BaseModel):
    baseline_run: str = Field(max_length=40)
    candidate_run: str = Field(max_length=40)


class AssociationDecision(BaseModel):
    accept: bool


class GateRequest(BaseModel):
    run_id: str = Field(max_length=40)
    baseline_run: str | None = Field(default=None, max_length=40)


class ExportRequest(BaseModel):
    format: str = Field(max_length=10)


class UserRequest(BaseModel):
    username: str = Field(min_length=1, max_length=40)
    role: str = Field(max_length=16)
    password: str = Field(min_length=10, max_length=200)


def _page(items: list, cursor: str | None, limit: int) -> dict:
    """Opaque offset cursor. Stable because every list is returned in a fixed order."""
    start = 0
    if cursor:
        try:
            start = int(base64.urlsafe_b64decode(cursor.encode()).decode())
        except (ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(422, "bad cursor") from exc
    end = start + limit
    nxt = base64.urlsafe_b64encode(str(end).encode()).decode() if end < len(items) else None
    return {"items": items[start:end], "next_cursor": nxt, "total": len(items)}


def _host_only(value: str) -> str:
    value = value.strip().lower()
    if value.startswith("["):
        return value.split("]", 1)[0] + "]"
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


def create_app(home: Path, *, start_coordinator: bool = True, cookie_secure: bool = False,
               allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "[::1]", "testserver")) -> FastAPI:
    home = Path(home)
    ws = Workspace(home)
    lock = threading.RLock()
    app = FastAPI(title="WebAegis", version=__version__, docs_url="/api/docs", redoc_url=None,
                  openapi_url="/api/openapi.json")
    app.state.ws = ws
    app.state.coordinator = None
    if start_coordinator:
        from .jobs import Coordinator
        app.state.coordinator = Coordinator(home)
        app.state.coordinator.start()

    def shutdown() -> None:
        if app.state.coordinator:
            app.state.coordinator.stop()
            app.state.coordinator = None

    app.state.shutdown = shutdown
    app.router.on_shutdown.append(shutdown)

    def accounts() -> Accounts:
        return ws.accounts

    # --- errors ----------------------------------------------------------------------------
    def _err(code: str, detail: str, status: int) -> JSONResponse:
        return JSONResponse({"error": code, "detail": detail}, status_code=status)

    @app.exception_handler(NotFound)
    async def _nf(_: Request, exc: NotFound):
        return _err("not_found", str(exc), 404)

    @app.exception_handler(Conflict)
    async def _cf(_: Request, exc: Conflict):
        return _err("conflict", str(exc), 409)

    @app.exception_handler(CapacityError)
    async def _cap(_: Request, exc: CapacityError):
        return JSONResponse({"error": "busy", "detail": str(exc)}, status_code=429, headers={"Retry-After": "10"})

    @app.exception_handler(ReviewError)
    async def _rv(_: Request, exc: ReviewError):
        return _err(exc.code, str(exc), _REVIEW_STATUS.get(exc.code, 422))

    @app.exception_handler(AuthError)
    async def _au(_: Request, exc: AuthError):
        return _err(exc.code, str(exc), _AUTH_STATUS.get(exc.code, 403))

    @app.exception_handler(SnapshotError)
    async def _sn(_: Request, exc: SnapshotError):
        return _err("invalid_snapshot", str(exc), 422)

    @app.exception_handler(ValueError)
    async def _ve(_: Request, exc: ValueError):
        return _err("invalid", str(exc), 422)

    # --- transport guards --------------------------------------------------------------------
    @app.middleware("http")
    async def guards(request: Request, call_next):
        if _host_only(request.headers.get("host") or "") not in allowed_hosts:
            return _err("bad_host", "unknown Host header", 400)
        length = request.headers.get("content-length")
        if length and (not length.isdigit() or int(length) > MAX_BODY):
            return _err("too_large", f"request bodies are limited to {MAX_BODY} bytes", 413)
        origin = request.headers.get("origin")
        if request.method in _UNSAFE and origin and _host_only(origin.split("://", 1)[-1]) not in allowed_hosts:
            return _err("bad_origin", "cross-origin requests are not allowed", 403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    # --- authentication ----------------------------------------------------------------------
    def principal(request: Request) -> Principal:
        token = request.cookies.get(COOKIE)
        via_cookie = True
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            token, via_cookie = auth[7:].strip(), False
        with lock:
            p = accounts().principal(token)
        if via_cookie and request.method in _UNSAFE:
            Accounts.check_csrf(p, request.headers.get("x-csrf-token"))
        return p

    def need(permission: str):
        def dep(p: Principal = Depends(principal)) -> Principal:
            p.require(permission)
            return p
        return dep

    def _perms(p: Principal) -> list[str]:
        return sorted(k for k, v in PERMISSIONS.items() if p.role in v)

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok", "version": __version__, "schema_version": ws.store.schema_version}

    @app.post("/api/v1/auth/login")
    def login(body: LoginRequest, response: Response):
        with lock:
            token, p = accounts().login(body.username, body.password)
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=cookie_secure, path="/",
                            max_age=int(ws.accounts.session_hours * 3600))
        out = {"username": p.username, "role": p.role, "csrf_token": p.csrf_token, "permissions": _perms(p)}
        if body.want_token:
            out["token"] = token
        return out

    @app.post("/api/v1/auth/logout")
    def logout(request: Request, response: Response, p: Principal = Depends(principal)):
        auth = request.headers.get("authorization", "")
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else request.cookies.get(COOKIE, "")
        with lock:
            accounts().logout(token)
            ws.store.audit(p.username, "auth.logout", p.user_id)
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/v1/auth/session")
    def session(p: Principal = Depends(principal)):
        return {"username": p.username, "role": p.role, "csrf_token": p.csrf_token, "permissions": _perms(p)}

    # --- reference data ------------------------------------------------------------------------
    @app.get("/api/v1/meta")
    def meta(p: Principal = Depends(need("read"))):
        with lock:
            rev, policy = ws.current_policy()
        return {"version": __version__, "profiles": PROFILES, "profile_descriptions": PROFILE_DESCRIPTIONS,
                "states": STATES, "export_formats": FORMATS, "policy": policy, "policy_revision": rev}

    @app.get("/api/v1/rules")
    def rules(p: Principal = Depends(need("read"))):
        return rule_catalog()

    @app.get("/api/v1/stats")
    def stats(p: Principal = Depends(need("read"))):
        with lock:
            return ws.stats()

    # --- projects, scopes, snapshots -------------------------------------------------------------
    def _hide_roots(rows: list[dict], p: Principal) -> list[dict]:
        if p.role != "admin":
            for s in rows:
                s.pop("root", None)
        return rows

    @app.get("/api/v1/projects")
    def projects(p: Principal = Depends(need("read"))):
        with lock:
            return ws.list_projects()

    @app.post("/api/v1/projects", status_code=201)
    def create_project(body: ProjectRequest, p: Principal = Depends(need("project.create"))):
        with lock:
            return ws.get_project(ws.create_project(body.name, actor=p.username, description=body.description))

    @app.get("/api/v1/projects/{ref}")
    def project(ref: str, p: Principal = Depends(need("read"))):
        with lock:
            data = ws.get_project(ref)
        _hide_roots(data["scopes"], p)
        return data

    @app.get("/api/v1/scopes")
    def scopes(project: str | None = None, p: Principal = Depends(need("read"))):
        with lock:
            return _hide_roots(ws.list_scopes(project), p)

    @app.post("/api/v1/scopes", status_code=201)
    def approve(body: ScopeRequest, p: Principal = Depends(need("scope.approve"))):
        with lock:
            ws.project_id(body.project)  # over HTTP the project must already exist
            sid = ws.approve_scope(Path(body.root), approved_by=p.username, purpose=body.purpose, days=body.days,
                                   project=body.project, fixture_profile=body.fixture_profile)
            return next(s for s in ws.list_scopes(body.project) if s["id"] == sid)

    @app.post("/api/v1/scopes/{scope_id}/revoke")
    def revoke(scope_id: str, p: Principal = Depends(need("scope.revoke"))):
        with lock:
            return {"scope": scope_id, "runs_canceled": ws.revoke_scope(scope_id, actor=p.username)}

    def _public_snapshot(data: dict) -> dict:
        data = dict(data)
        data.pop("staging", None)
        data["assets"] = [{k: a[k] for k in ("path", "size", "language", "sha256") if k in a} for a in data["assets"]]
        return data

    @app.get("/api/v1/snapshots")
    def snapshots(project: str | None = None, p: Principal = Depends(need("read"))):
        with lock:
            return ws.list_snapshots(project)

    @app.post("/api/v1/snapshots", status_code=201)
    def create_snapshot(body: SnapshotRequest, p: Principal = Depends(need("snapshot.create"))):
        with lock:
            sid = ws.snapshot(Path(body.root), actor=p.username, label=body.label, project=body.project)
            return _public_snapshot(ws.get_snapshot(sid))

    @app.get("/api/v1/snapshots/{snap_id}")
    def snapshot(snap_id: str, p: Principal = Depends(need("read"))):
        with lock:
            return _public_snapshot(ws.get_snapshot(snap_id))

    # --- runs ------------------------------------------------------------------------------------------
    @app.get("/api/v1/runs")
    def runs(project: str | None = None, cursor: str | None = None, limit: int = Query(50, ge=1, le=200),
             p: Principal = Depends(need("read"))):
        with lock:
            items = list(reversed(ws.list_runs(project, limit=10_000)))
        return _page(items, cursor, limit)

    @app.post("/api/v1/runs", status_code=202)
    def create_run(body: RunRequest, p: Principal = Depends(need("run.create")),
                   idempotency_key: str | None = Header(default=None, max_length=80)):
        req_hash = hashlib.sha256(canonical_json(body.model_dump()).encode()).hexdigest()
        with lock:
            if idempotency_key:
                prior = ws.store.one("SELECT request_hash, response_json FROM idempotency WHERE key=? AND actor=? "
                                     "AND route='runs.create'", idempotency_key, p.user_id)
                if prior:
                    if prior["request_hash"] != req_hash:
                        raise Conflict("this Idempotency-Key was already used for a different request")
                    return json.loads(prior["response_json"])
            run_id = ws.queue_run(body.snapshot_id, body.profile, actor=p.username)
            out = ws.get_run(run_id)
            if idempotency_key:
                with ws.store.transaction() as db:
                    db.execute("INSERT INTO idempotency VALUES (?,?,?,?,?,?)",
                               (idempotency_key, p.user_id, "runs.create", req_hash, json.dumps(out), iso(utcnow())))
        if app.state.coordinator:
            app.state.coordinator.notify()
        return out

    @app.get("/api/v1/runs/{run_id}")
    def run(run_id: str, p: Principal = Depends(need("read"))):
        with lock:
            return {**ws.get_run(run_id), "progress": ws.run_progress(run_id)}

    @app.post("/api/v1/runs/{run_id}/cancel", status_code=202)
    def cancel(run_id: str, p: Principal = Depends(need("run.cancel"))):
        with lock:
            return {"run": run_id, "status": ws.cancel_run(run_id, actor=p.username)}

    @app.get("/api/v1/runs/{run_id}/coverage")
    def coverage(run_id: str, p: Principal = Depends(need("read"))):
        with lock:
            return {"summary": ws.coverage_summary(run_id), "assets": ws.coverage(run_id)}

    @app.get("/api/v1/runs/{run_id}/findings")
    def findings(run_id: str, severity: str | None = None, state: str | None = None, adapter: str | None = None,
                 rule: str | None = None, q: str | None = Query(None, max_length=100), cursor: str | None = None,
                 limit: int = Query(100, ge=1, le=500), p: Principal = Depends(need("read"))):
        with lock:
            items = ws.findings(run_id, severity=severity, state=state, adapter=adapter, rule=rule, q=q)
        return _page(items, cursor, limit)

    @app.get("/api/v1/runs/{run_id}/gates")
    def gate_history(run_id: str, p: Principal = Depends(need("read"))):
        with lock:
            return ws.gate_history(run_id)

    # --- findings and review ------------------------------------------------------------------------------
    @app.get("/api/v1/findings/{finding_id}")
    def finding(finding_id: str, p: Principal = Depends(need("read"))):
        with lock:
            return ws.get_finding(finding_id)

    @app.post("/api/v1/findings/{finding_id}/decisions", status_code=201)
    def decide(finding_id: str, body: DecisionRequest, p: Principal = Depends(principal)):
        p.require(_TRIAGE_PERMISSION.get(body.state, "triage.basic"))
        with lock:
            return ws.decide(finding_id, body.state, actor=p.username, role=p.role, reason=body.reason,
                             expires_at=body.expires_at, expected_revision=body.expected_revision,
                             comparison_id=body.comparison_id)

    @app.get("/api/v1/exceptions")
    def exceptions(project: str | None = None, p: Principal = Depends(need("read"))):
        with lock:
            return ws.exceptions(project)

    @app.post("/api/v1/comparisons", status_code=201)
    def compare(body: CompareRequest, p: Principal = Depends(need("comparison.create"))):
        with lock:
            return ws.compare(body.baseline_run, body.candidate_run, actor=p.username)

    @app.get("/api/v1/comparisons/{comp_id}")
    def comparison(comp_id: str, p: Principal = Depends(need("read"))):
        with lock:
            return ws.get_comparison(comp_id)

    @app.post("/api/v1/associations/{assoc_id}/decision")
    def association(assoc_id: str, body: AssociationDecision, p: Principal = Depends(need("association.decide"))):
        with lock:
            return ws.decide_association(assoc_id, body.accept, actor=p.username, role=p.role)

    # --- policy and gate -------------------------------------------------------------------------------------
    @app.get("/api/v1/policy")
    def policy(p: Principal = Depends(need("read"))):
        with lock:
            rev, pol = ws.current_policy()
            return {"revision": rev, "policy": pol, "history": ws.policy_revisions()[:20]}

    @app.put("/api/v1/policy")
    def put_policy(body: dict, p: Principal = Depends(need("policy.update"))):
        with lock:
            rev = ws.save_policy(body, actor=p.username)
            return {"revision": rev, "policy": ws.current_policy()[1]}

    @app.post("/api/v1/gates")
    def gate(body: GateRequest, p: Principal = Depends(need("gate.evaluate"))):
        with lock:
            result = ws.gate(body.run_id, None, actor=p.username, baseline_run=body.baseline_run)
        return {"verdict": result.verdict, "exit_code": result.exit_code, "reasons": result.reasons}

    # --- exports -------------------------------------------------------------------------------------------------
    @app.post("/api/v1/runs/{run_id}/exports", status_code=201)
    def create_export(run_id: str, body: ExportRequest, p: Principal = Depends(need("export.create"))):
        with lock:
            ws.export(run_id, body.format, actor=p.username)
            return ws.list_exports(run_id)[0]

    @app.get("/api/v1/exports")
    def exports(run_id: str | None = None, p: Principal = Depends(need("export.read"))):
        with lock:
            return ws.list_exports(run_id)

    @app.get("/api/v1/exports/{export_id}/download")
    def download(export_id: str, p: Principal = Depends(need("export.read"))):
        with lock:
            data, row = ws.read_export(export_id)
            ws.store.audit(p.username, "export.download", export_id)
        media = {"json": "application/json", "sarif": "application/sarif+json", "html": "text/html; charset=utf-8",
                 "csv": "text/csv; charset=utf-8", "bundle": "application/zip"}[row["format"]]
        # Reports are downloads, never rendered in this origin (an HTML report runs under its own CSP).
        return Response(data, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{row["run_id"]}-{row["filename"]}"',
            "X-Content-SHA256": row["blob_digest"]})

    # --- audit and users -------------------------------------------------------------------------------------
    @app.get("/api/v1/audit")
    def audit(limit: int = Query(100, ge=1, le=500), before: int | None = None, entity: str | None = None,
              p: Principal = Depends(need("audit.read"))):
        with lock:
            return ws.audit_events(limit, before, entity)

    @app.get("/api/v1/audit/verify")
    def audit_verify(p: Principal = Depends(need("audit.read"))):
        with lock:
            ok, n, bad = ws.store.verify_audit()
            return {"ok": ok, "events": n, "first_bad_seq": bad, "head": ws.store.audit_head()}

    @app.get("/api/v1/users")
    def users(p: Principal = Depends(need("user.manage"))):
        with lock:
            return accounts().list_users()

    @app.post("/api/v1/users", status_code=201)
    def create_user(body: UserRequest, p: Principal = Depends(need("user.manage"))):
        with lock:
            return accounts().create_user(body.username, body.role, body.password, actor=p.username)

    @app.post("/api/v1/users/{username}/disable")
    def disable_user(username: str, p: Principal = Depends(need("user.manage"))):
        if username.lower() == p.username:
            raise Conflict("you cannot disable your own account")
        with lock:
            accounts().disable_user(username, actor=p.username)
        return {"ok": True}

    # --- web UI -----------------------------------------------------------------------------------------------
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    return app
