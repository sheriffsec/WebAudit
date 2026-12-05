"""Shared, validated data models for scans and findings."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field, model_validator


Severity = Literal["critical", "high", "medium", "low", "info"]
RunStatus = Literal["queued", "running", "completed", "failed", "stopped"]
ToolState = Literal["waiting", "running", "done", "skipped", "failed"]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    run_id: str
    tools: list[str] = Field(default_factory=list)
    finding_type: str
    title: str
    severity: Severity
    url: str
    evidence_masked: str = Field(default="", max_length=1000)
    cwe: int | None = None
    owasp_2025: str | None = None
    attack_techniques: list[str] = Field(default_factory=list)
    level: int = Field(ge=1, le=3)
    raw_ref: str | None = None
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def open_remote_access_port_is_informational(self) -> "Finding":
        if self.finding_type == "open_remote_access_port":
            self.severity = "info"
        return self


class ToolStatus(BaseModel):
    name: str
    status: ToolState = "waiting"
    reason: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None


class ScanRun(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    target_name: str
    target_url: str
    level: int = Field(ge=1, le=3)
    status: RunStatus = "queued"
    tools: list[ToolStatus] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utc_now)
    finished_at: datetime | None = None
    score: int | None = Field(default=None, ge=0, le=100)
    grade: str | None = None
    error: str | None = None
    owner_id: str | None = None
    observations: list[dict[str, object]] = Field(default_factory=list)
    ai_explanations: dict[str, dict[str, object]] = Field(default_factory=dict)
    summary: str | None = None

    @model_validator(mode="after")
    def refresh_open_port_summary(self) -> "ScanRun":
        if self.summary and any(item.finding_type == "open_remote_access_port" for item in self.findings):
            high_count = sum(item.severity in {"critical", "high"} for item in self.findings)
            self.summary = (
                f"The scan recorded {len(self.findings)} findings. "
                f"{high_count} are high or critical; start with those, then review the evidence and fixes below."
            )
        return self
