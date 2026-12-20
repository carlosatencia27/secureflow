"""Validación estricta del reporte que entra al panel."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Status = Literal["blocking", "waived", "info", "ignored"]


class FindingIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    fingerprint: str = Field(max_length=64)
    tool: str = Field(max_length=32)
    category: Literal["secret", "code", "dependency", "config"]
    rule_id: str = Field(max_length=300)
    severity: Severity
    status: Status
    title: str = Field(max_length=2000)
    file: str = Field(max_length=500)
    line: int = Field(ge=0)
    package: str | None = Field(default=None, max_length=200)
    installed_version: str | None = Field(default=None, max_length=100)
    fix: str | None = Field(default=None, max_length=2000)
    cve: str | None = Field(default=None, max_length=64)
    cvss: float | None = Field(default=None, ge=0, le=10)


class Context(BaseModel):
    model_config = ConfigDict(extra="ignore")
    repo: str | None = Field(default=None, max_length=200)
    ref: str | None = Field(default=None, max_length=300)
    commit: str | None = Field(default=None, max_length=64)
    pull_request: int | None = None
    run_url: str | None = Field(default=None, max_length=500)


class Summary(BaseModel):
    model_config = ConfigDict(extra="ignore")
    blocking: int = Field(ge=0)
    waived: int = Field(ge=0)
    info: int = Field(ge=0)
    ignored: int = Field(ge=0)
    by_severity: dict[str, int]


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    schema_: Literal["secureflow-report/1"] = Field(alias="schema")
    report_id: str = Field(min_length=8, max_length=64)
    created_at: datetime
    context: Context
    decision: Literal["blocked", "passed"]
    summary: Summary
    findings: list[FindingIn] = Field(max_length=10000)
