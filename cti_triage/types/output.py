"""파이프라인 출력 타입."""

from __future__ import annotations

from pydantic import BaseModel, Field

from cti_triage.types.ioc import ScoredIoC
from cti_triage.types.profile import ThreatActorProfile


class FilteredItem(BaseModel):
    value: str
    ioc_type: str
    reason: str


class PipelineStats(BaseModel):
    total_raw: int = 0
    after_normalize: int = 0
    duplicates_removed: int = 0
    noise_filtered: int = 0
    final_count: int = 0
    processing_time_ms: int = 0
    parse_errors: int = 0
    normalize_errors: int = 0
    fuzzy_merged: int = 0
    age_filtered: int = 0
    reputation_filtered: int = 0
    mitre_mapped: int = 0
    profiles_generated: int = 0
    history_matches: int = 0
    llm_enriched: int = 0
    llm_tokens: int = 0
    llm_cache_hits: int = 0


class PipelineOutput(BaseModel):
    scored: list[ScoredIoC] = Field(default_factory=list)
    noise: list[FilteredItem] = Field(default_factory=list)
    stats: PipelineStats = Field(default_factory=PipelineStats)
    profiles: list[ThreatActorProfile] = Field(default_factory=list)
