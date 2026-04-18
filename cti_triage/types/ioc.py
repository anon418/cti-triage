"""IoC 관련 핵심 타입 정의."""

from __future__ import annotations

from datetime import datetime, timezone
from cti_triage.types._compat import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class IoCType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    SUBDOMAIN = "subdomain"
    PHONE_NUMBER = "phone_number"
    CVE_ID = "cve_id"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class SourceRef(BaseModel):
    source_type: str
    source_name: str
    source_id: str | None = None
    url: str | None = None
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    analyst_note: str | None = None
    original_snapshot: str | None = None


class RawIoC(BaseModel):
    raw_value: str
    suggested_type: IoCType | None = None
    source: SourceRef
    tags: list[str] = Field(default_factory=list)
    source_confidence: float | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class NormalizedIoC(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    ioc_type: IoCType
    value: str
    raw_value: str
    sources: list[SourceRef] = Field(default_factory=list)
    first_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    tags: list[str] = Field(default_factory=list)
    confidence: float | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class ScoreBreakdown(BaseModel):
    base_score: float = 0.0
    source_count_bonus: float = 0.0
    recency_bonus: float = 0.0
    tag_weight: float = 0.0
    confidence_factor: float = 0.0
    reputation_factor: float = 0.0
    reasons: list[str] = Field(default_factory=list)


class ScoredIoC(BaseModel):
    ioc: NormalizedIoC
    score: float = 0.0
    severity: Severity = Severity.LOW
    score_breakdown: ScoreBreakdown = Field(default_factory=ScoreBreakdown)
    mitre_ttps: list[str] = Field(default_factory=list)
    llm_summary: str | None = None
    is_noise: bool = False
    noise_reason: str | None = None
    is_duplicate: bool = False
    duplicate_of: UUID | None = None
