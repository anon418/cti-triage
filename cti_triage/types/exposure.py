"""Exposure evidence models for domain-centered CTI reports."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator

from cti_triage.types._compat import StrEnum


class EvidenceType(StrEnum):
    CREDENTIAL_LEAK = "credential_leak"
    TELEGRAM_POST = "telegram_post"
    PHISHING_DOMAIN = "phishing_domain"
    SOURCE_CODE_EXPOSURE = "source_code_exposure"
    FINANCIAL_DATA = "financial_data"
    EXPOSED_SERVICE = "exposed_service"
    SESSION_COOKIE = "session_cookie"
    DARKWEB_LISTING = "darkweb_listing"
    OTHER = "other"


class SourceCategory(StrEnum):
    DARKWEB = "darkweb"
    DEEPWEB = "deepweb"
    TELEGRAM = "telegram"
    SHODAN = "shodan"
    GITHUB = "github"
    MISP = "misp"
    OPENCTI = "opencti"
    OSINT = "osint"
    INTERNAL = "internal"
    MANUAL = "manual"
    OTHER = "other"


class ExposureSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ExposureEvidence(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    evidence_type: EvidenceType = EvidenceType.OTHER
    target_domain: str
    affected_asset: str | None = None
    affected_identity: str | None = None
    secret_type: str | None = None
    secret_value: str | None = Field(default=None, exclude=True)
    masked_secret: str | None = None
    source_category: SourceCategory = SourceCategory.OTHER
    source_name: str
    source_url: str | None = None
    observed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    raw_snapshot_ref: str | None = None
    legality_flag: str = "review_required"
    confidence: float = 0.5
    severity: ExposureSeverity = ExposureSeverity.LOW
    risk_score: float = 0.0
    tags: list[str] = Field(default_factory=list)
    title: str | None = None
    description: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("target_domain")
    @classmethod
    def normalize_domain(cls, value: str) -> str:
        return value.strip().lower().rstrip(".")

    @field_validator("confidence")
    @classmethod
    def normalize_confidence(cls, value: float) -> float:
        if value > 1.0:
            value = value / 100.0
        return max(0.0, min(1.0, value))


class ExposureReportStats(BaseModel):
    total_evidence: int = 0
    credential_leaks: int = 0
    unique_identities: int = 0
    plaintext_secret_count: int = 0
    plaintext_secret_ratio: float = 0.0
    high_risk_accounts: int = 0
    telegram_findings: int = 0
    phishing_findings: int = 0
    source_code_findings: int = 0
    financial_findings: int = 0
    infra_findings: int = 0
    session_cookie_findings: int = 0
    earliest_seen: datetime | None = None
    latest_seen: datetime | None = None


class ExposureReport(BaseModel):
    target_domain: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    evidence: list[ExposureEvidence] = Field(default_factory=list)
    stats: ExposureReportStats = Field(default_factory=ExposureReportStats)

