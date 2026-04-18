"""공용 테스트 fixtures."""

import pytest

from cti_triage.types.config import AppConfig
from cti_triage.types.ioc import (
    IoCType, NormalizedIoC, RawIoC, ScoredIoC,
    ScoreBreakdown, Severity, SourceRef,
)
from cti_triage.types.output import PipelineOutput, PipelineStats


@pytest.fixture
def default_config() -> AppConfig:
    return AppConfig()


@pytest.fixture
def sample_source() -> SourceRef:
    return SourceRef(source_type="test", source_name="test-feed")


@pytest.fixture
def sample_raw_ioc(sample_source) -> RawIoC:
    return RawIoC(
        raw_value="1.2.3.4",
        suggested_type=IoCType.IPV4,
        source=sample_source,
        tags=["c2"],
    )


@pytest.fixture
def sample_normalized_ioc() -> NormalizedIoC:
    return NormalizedIoC(
        ioc_type=IoCType.IPV4,
        value="1.2.3.4",
        raw_value="1[.]2[.]3[.]4",
        tags=["c2"],
    )


@pytest.fixture
def sample_scored_ioc(sample_normalized_ioc) -> ScoredIoC:
    return ScoredIoC(
        ioc=sample_normalized_ioc,
        score=75.0,
        severity=Severity.HIGH,
        score_breakdown=ScoreBreakdown(
            base_score=30, tag_weight=20,
            recency_bonus=15, confidence_factor=0.7,
            reasons=["Base(IPv4):30", "Tag(c2):+20"],
        ),
        mitre_ttps=["T1071"],
    )


@pytest.fixture
def sample_output(sample_scored_ioc) -> PipelineOutput:
    return PipelineOutput(
        scored=[sample_scored_ioc],
        stats=PipelineStats(total_raw=5, final_count=1),
    )
