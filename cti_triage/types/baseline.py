"""Seed-only baseline report models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator


SeedType = Literal["domain", "ip", "email", "org_name", "brand_name"]


class BaselineSeed(BaseModel):
    seed_type: SeedType
    value: str

    @field_validator("value")
    @classmethod
    def normalize_value(cls, value: str) -> str:
        return value.strip()


class BaselineScopeItem(BaseModel):
    scope_type: SeedType
    value: str
    confidence: str = "user_supplied"
    note: str


class CollectionGap(BaseModel):
    category: str
    status: str = "not_collected"
    why_it_matters: str
    recommended_channels: list[str] = Field(default_factory=list)


class RecommendedChannel(BaseModel):
    name: str
    purpose: str
    input_required: str
    network_access: bool = False
    default_enabled: bool = False
    output_mapping: str
    caution: str


class SeedBaselineRequest(BaseModel):
    domain: list[str] = Field(default_factory=list)
    ip: list[str] = Field(default_factory=list)
    email: list[str] = Field(default_factory=list)
    org_name: list[str] = Field(default_factory=list)
    brand_name: list[str] = Field(default_factory=list)

    @field_validator("domain", "ip", "email", "org_name", "brand_name", mode="before")
    @classmethod
    def listify(cls, value: object) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        if isinstance(value, list):
            return value
        return [str(value)]

    @model_validator(mode="after")
    def require_seed(self) -> "SeedBaselineRequest":
        if not self.seeds:
            raise ValueError("at least one seed is required")
        return self

    @property
    def seeds(self) -> list[BaselineSeed]:
        items: list[BaselineSeed] = []
        for seed_type in ("domain", "ip", "email", "org_name", "brand_name"):
            values = getattr(self, seed_type)
            for value in values:
                cleaned = value.strip()
                if cleaned:
                    items.append(BaselineSeed(seed_type=seed_type, value=cleaned))
        return items


class SeedBaselineReport(BaseModel):
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    report_type: str = "seed_baseline"
    assertion_level: str = "non_assertive"
    seeds: list[BaselineSeed]
    known_scope: list[BaselineScopeItem]
    collection_gaps: list[CollectionGap]
    recommended_channels: list[RecommendedChannel]
    non_assertive_summary: str
    next_steps: list[str] = Field(default_factory=list)
