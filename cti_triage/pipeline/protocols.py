"""파이프라인 프로토콜 (Rust trait 대응) — 구조적 타이핑."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable
from uuid import UUID

from cti_triage.types.config import ScoringConfig
from cti_triage.types.error import PartialResult, TriageError
from cti_triage.types.ioc import (
    NormalizedIoC,
    RawIoC,
    ScoreBreakdown,
    ScoredIoC,
    Severity,
)
from cti_triage.types.output import FilteredItem, PipelineOutput


# ── IngestInput ──────────────────────────────────────────────

@dataclass
class FileInput:
    path: Path


@dataclass
class StdinInput:
    text: str


@dataclass
class BytesInput:
    data: bytes
    name: str


IngestInput = FileInput | StdinInput | BytesInput


# ── IngestSource Protocol ────────────────────────────────────

@runtime_checkable
class IngestSource(Protocol):
    def source_type(self) -> str: ...
    def parse(self, inp: IngestInput) -> PartialResult[RawIoC]: ...


# ── Dedup ────────────────────────────────────────────────────

@dataclass
class DeduplicateResult:
    unique: list[NormalizedIoC] = field(default_factory=list)
    duplicates_removed: int = 0
    merge_log: list[tuple[UUID, list[UUID]]] = field(default_factory=list)


# ── NoiseFilter Protocol ─────────────────────────────────────

@runtime_checkable
class NoiseFilter(Protocol):
    def name(self) -> str: ...
    def check(self, ioc: NormalizedIoC) -> str | None:
        """None이면 통과, 문자열이면 필터링 사유."""
        ...


# ── FilterChain ──────────────────────────────────────────────

@dataclass
class FilterStats:
    allowlist_filtered: int = 0
    age_filtered: int = 0
    reputation_filtered: int = 0


@dataclass
class FilterResult:
    passed: list[NormalizedIoC] = field(default_factory=list)
    filtered: list[FilteredItem] = field(default_factory=list)
    stats: FilterStats = field(default_factory=FilterStats)


class FilterChain:
    def __init__(self, filters: list[NoiseFilter]) -> None:
        self._filters = filters

    def apply(self, iocs: list[NormalizedIoC]) -> FilterResult:
        result = FilterResult()
        for ioc in iocs:
            reason: str | None = None
            filter_name = ""
            for f in self._filters:
                reason = f.check(ioc)
                if reason is not None:
                    filter_name = f.name()
                    break
            if reason is None:
                result.passed.append(ioc)
            else:
                result.filtered.append(FilteredItem(
                    value=ioc.value,
                    ioc_type=ioc.ioc_type,
                    reason=reason,
                ))
                if filter_name == "allowlist":
                    result.stats.allowlist_filtered += 1
                elif filter_name == "age":
                    result.stats.age_filtered += 1
                elif filter_name == "reputation":
                    result.stats.reputation_filtered += 1
        return result


# ── Scorer Protocol ──────────────────────────────────────────

@dataclass
class ScoreResult:
    score: float
    severity: Severity
    breakdown: ScoreBreakdown


@runtime_checkable
class Scorer(Protocol):
    def score(self, ioc: NormalizedIoC, config: ScoringConfig) -> ScoreResult: ...


# ── OutputRenderer Protocol ──────────────────────────────────

@runtime_checkable
class OutputRenderer(Protocol):
    def format_name(self) -> str: ...
    def render(self, output: PipelineOutput) -> str: ...
