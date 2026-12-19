"""Typed evidence contract (plan capability C010).

Every adapter returns ``AdapterResult`` objects. Evidence is immutable and sanitized:
it carries a rule identity, a typed locator and a safe message, never raw scanner
output, source excerpts or secret values. Findings are derived from evidence and
managed separately (see ``store.py`` and ``review.py``).
"""

from __future__ import annotations

import hashlib
import json
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "webaegis.evidence/1"

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


def _safe_rel_path(value: str) -> str:
    if not value or value.startswith("/") or "\\" in value or "\x00" in value:
        raise ValueError("path must be a relative POSIX path")
    if any(part in ("", ".", "..") for part in value.split("/")):
        raise ValueError("path must not contain empty, '.' or '..' segments")
    return value


RelPath = Annotated[str, AfterValidator(_safe_rel_path)]


class SourceLocator(_Frozen):
    kind: Literal["source"] = "source"
    path: RelPath
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    start_column: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _range(self) -> SourceLocator:
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        return self


class DependencyLocator(_Frozen):
    kind: Literal["dependency"] = "dependency"
    lockfile: RelPath
    ecosystem: Literal["PyPI", "npm"]
    name: str = Field(min_length=1, max_length=214)
    version: str = Field(min_length=1, max_length=64)


class SpecLocator(_Frozen):
    kind: Literal["spec"] = "spec"
    path: RelPath
    pointer: str  # JSON Pointer, e.g. /paths/~1orders/delete

    @field_validator("pointer")
    @classmethod
    def _ptr(cls, v: str) -> str:
        if v and not v.startswith("/"):
            raise ValueError("pointer must be a JSON Pointer")
        return v


class HttpLocator(_Frozen):
    kind: Literal["http"] = "http"
    recording: RelPath
    exchange: str  # label of the recorded request, e.g. "GET /login"
    header: str | None = None


Locator = Annotated[
    SourceLocator | DependencyLocator | SpecLocator | HttpLocator,
    Field(discriminator="kind"),
]


class Evidence(_Frozen):
    """One sanitized observation produced by one adapter."""

    schema_version: Literal["webaegis.evidence/1"] = SCHEMA_VERSION
    adapter: str
    adapter_version: str
    rule_id: str = Field(pattern=r"^[A-Z0-9][A-Z0-9._-]{1,63}$")
    title: str = Field(max_length=200)
    message: str = Field(max_length=500)
    severity: Severity
    confidence: Confidence
    cwe: str | None = Field(default=None, pattern=r"^CWE-\d{1,5}$")
    locator: Locator
    meta: dict[str, Any] = Field(default_factory=dict)

    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(canonical_json(self.model_dump()).encode()).hexdigest()


CoverageState = Literal["scanned", "partial", "failed", "skipped", "unavailable"]


class Coverage(_Frozen):
    """What one adapter did with one asset (or with the run as a whole: asset="*")."""

    adapter: str
    asset: str
    state: CoverageState
    reason: str = ""


class AdapterResult(BaseModel):
    adapter: str
    adapter_version: str
    evidence: list[Evidence] = Field(default_factory=list)
    coverage: list[Coverage] = Field(default_factory=list)
    data_digest: str | None = None  # e.g. advisory snapshot digest

    @property
    def status(self) -> Literal["COMPLETE", "PARTIAL", "FAILED"]:
        states = {c.state for c in self.coverage}
        if not states:
            return "COMPLETE"  # nothing applicable to scan
        if states <= {"failed", "unavailable"}:
            return "FAILED"
        if states & {"failed", "partial", "unavailable"}:
            return "PARTIAL"
        return "COMPLETE"


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()
