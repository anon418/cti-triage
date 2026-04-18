"""위협 행위자 프로파일 타입 (5W1H + Diamond Model)."""

from __future__ import annotations

from datetime import datetime, timezone
from cti_triage.types._compat import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class RecommendationPriority(StrEnum):
    IMMEDIATE = "immediate"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class WhoProfile(BaseModel):
    aliases: list[str] = Field(default_factory=list)
    attribution: str = "Unknown"
    sophistication: str = "Unknown"


class WhatProfile(BaseModel):
    target_sectors: list[str] = Field(default_factory=list)
    target_assets: list[str] = Field(default_factory=list)
    ioc_types_used: list[str] = Field(default_factory=list)


class WhenProfile(BaseModel):
    first_activity: datetime | None = None
    last_activity: datetime | None = None
    active_hours: list[int] = Field(default_factory=list)
    campaign_duration_days: int | None = None


class WhereProfile(BaseModel):
    origin_countries: list[str] = Field(default_factory=list)
    target_regions: list[str] = Field(default_factory=list)
    infrastructure: list[str] = Field(default_factory=list)


class WhyProfile(BaseModel):
    motivation: str = "Unknown"
    objectives: list[str] = Field(default_factory=list)


class HowProfile(BaseModel):
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    malware_families: list[str] = Field(default_factory=list)


class DiamondModel(BaseModel):
    adversary: str = "Unknown"
    capability: list[str] = Field(default_factory=list)
    infrastructure: list[str] = Field(default_factory=list)
    victim: list[str] = Field(default_factory=list)
    meta: dict[str, str] = Field(default_factory=dict)


class Recommendation(BaseModel):
    priority: RecommendationPriority
    category: str
    action: str
    detail: str


class ThreatActorProfile(BaseModel):
    id: str
    name: str
    who: WhoProfile = Field(default_factory=WhoProfile)
    what: WhatProfile = Field(default_factory=WhatProfile)
    when_profile: WhenProfile = Field(default_factory=WhenProfile)
    where_profile: WhereProfile = Field(default_factory=WhereProfile)
    why_profile: WhyProfile = Field(default_factory=WhyProfile)
    how_profile: HowProfile = Field(default_factory=HowProfile)
    diamond: DiamondModel = Field(default_factory=DiamondModel)
    confidence: float = 0.0
    ioc_count: int = 0
    recommendations: list[Recommendation] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
