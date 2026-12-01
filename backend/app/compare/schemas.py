"""API models for Phase 6 comparisons. Kept beside the engine rather than in app/schemas.py."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from app.schemas import JobOut


class ComparisonCreate(BaseModel):
    base_project_id: str = Field(min_length=1, max_length=32)
    target_project_id: str = Field(min_length=1, max_length=32)
    name: str | None = Field(default=None, max_length=200)


class ComparisonRun(BaseModel):
    force: bool = False


class PairRequest(BaseModel):
    a_id: str = Field(min_length=1, max_length=32)
    b_id: str = Field(min_length=1, max_length=32)
    force: bool = False


class ComparisonSide(BaseModel):
    project_id: str
    project: str | None
    firmware_id: str | None
    firmware: str | None
    firmware_sha256: str | None


class ComparisonOut(BaseModel):
    id: str
    name: str
    base: ComparisonSide
    target: ComparisonSide
    status: str
    job_id: str | None
    engine_version: str
    config: dict[str, Any]
    inputs_digest: str | None
    cached: bool
    summary: dict[str, Any]
    error: str | None
    created_at: int
    started_at: int | None
    ended_at: int | None
    # A discovery or analysis job finished in either project after this comparison ran.
    stale: bool = False


class ComparisonStarted(BaseModel):
    comparison: ComparisonOut
    job: JobOut | None


class Page(BaseModel):
    total: int
    offset: int
    items: list[dict[str, Any]]
    counts: dict[str, Any] = Field(default_factory=dict)


class PairOut(BaseModel):
    a_id: str
    b_id: str
    status: str
    job_id: str | None = None
    error: str | None = None
    provider: str | None = None
    binary: dict[str, Any] | None = None
    functions: dict[str, Any] | None = None
