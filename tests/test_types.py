"""types/ 모듈 유닛 테스트."""

from uuid import UUID

from cti_triage.types.config import AppConfig, SeverityThresholds
from cti_triage.types.error import PartialResult, TriageError, ItemError
from cti_triage.filter.reputation import ReputationFilter
from cti_triage.ingest.generic_json import GenericJsonParser
from cti_triage.scoring.admiralty import AdmiraltyEvaluator
from cti_triage.types.ioc import (
    IoCType, NormalizedIoC, RawIoC, ScoredIoC,
    ScoreBreakdown, Severity, SourceRef,
)
from cti_triage.pipeline.protocols import BytesInput, StdinInput
from cti_triage.types.output import PipelineOutput, PipelineStats, FilteredItem


def test_ioc_type_values():
    assert IoCType.IPV4 == "ipv4"
    assert IoCType.DOMAIN == "domain"
    assert IoCType.HASH_SHA256 == "hash_sha256"


def test_severity_ordering():
    assert Severity.CRITICAL == "critical"
    assert Severity.LOW == "low"


def test_raw_ioc_creation(sample_raw_ioc):
    assert sample_raw_ioc.raw_value == "1.2.3.4"
    assert sample_raw_ioc.suggested_type == IoCType.IPV4
    assert "c2" in sample_raw_ioc.tags


def test_normalized_ioc_has_uuid():
    ioc = NormalizedIoC(ioc_type=IoCType.DOMAIN, value="evil.com", raw_value="evil.com")
    assert isinstance(ioc.id, UUID)


def test_scored_ioc_defaults():
    ioc = NormalizedIoC(ioc_type=IoCType.IPV4, value="1.1.1.1", raw_value="1.1.1.1")
    scored = ScoredIoC(ioc=ioc)
    assert scored.score == 0.0
    assert scored.severity == Severity.LOW
    assert scored.mitre_ttps == []


def test_partial_result():
    pr: PartialResult[str] = PartialResult()
    pr.items.append("ok")
    pr.errors.append(ItemError("test", TriageError("fail")))
    assert pr.success_count == 1
    assert pr.error_count == 1
    assert pr.has_errors()


def test_partial_result_empty():
    pr: PartialResult[int] = PartialResult()
    assert pr.success_count == 0
    assert not pr.has_errors()


def test_app_config_defaults():
    cfg = AppConfig()
    assert cfg.scoring.recency_days == 30
    assert cfg.filter.max_age_days == 90
    assert cfg.storage.enabled is False
    assert cfg.dedup.strategy == "both"


def test_severity_thresholds():
    t = SeverityThresholds()
    assert t.critical == 80.0
    assert t.high == 60.0
    assert t.medium == 40.0


def test_pipeline_stats_defaults():
    s = PipelineStats()
    assert s.total_raw == 0
    assert s.processing_time_ms == 0


def test_pipeline_output_defaults():
    o = PipelineOutput()
    assert o.scored == []
    assert o.noise == []
    assert o.profiles == []


def test_filtered_item():
    item = FilteredItem(value="google.com", ioc_type="domain", reason="allowlist")
    assert item.value == "google.com"
    assert item.reason == "allowlist"


def test_reputation_filter_uses_source_type():
    filt = ReputationFilter({"internal_siem": 1.0}, threshold=0.5, default_reputation=0.1)
    ioc = NormalizedIoC(
        ioc_type=IoCType.IPV4,
        value="1.2.3.4",
        raw_value="1.2.3.4",
        sources=[SourceRef(source_type="internal_siem", source_name="different-name")],
    )
    assert filt.check(ioc) is None


def test_reputation_filter_uses_default_for_unknown_source_type():
    filt = ReputationFilter({"internal_siem": 1.0}, threshold=0.6, default_reputation=0.5)
    ioc = NormalizedIoC(
        ioc_type=IoCType.IPV4,
        value="1.2.3.4",
        raw_value="1.2.3.4",
        sources=[SourceRef(source_type="unknown", source_name="internal_siem")],
    )
    assert filt.check(ioc) is not None


def test_admiralty_evaluator_prefers_source_type_and_sets_code():
    cfg = AppConfig()
    cfg.sources.reputation = {"internal_siem": 1.0}
    scored = ScoredIoC(
        ioc=NormalizedIoC(
            ioc_type=IoCType.IPV4,
            value="1.2.3.4",
            raw_value="1.2.3.4",
            sources=[SourceRef(source_type="internal_siem", source_name="different-name")],
            confidence=0.9,
        ),
        score=50.0,
        severity=Severity.MEDIUM,
    )
    count = AdmiraltyEvaluator().evaluate_batch([scored], cfg.sources, 0.5)
    assert count == 1
    assert scored.ioc.extra["admiralty_code"].startswith("A")


def test_generic_json_parser_preserves_type_hint():
    parser = GenericJsonParser()
    result = parser.parse(StdinInput(text='[{"value":"1.2.3.4","type":"ipaddr"}]'))
    assert result.error_count == 0
    assert result.success_count == 1
    assert result.items[0].suggested_type == IoCType.IPV4


def test_generic_json_parser_reports_missing_value():
    parser = GenericJsonParser()
    result = parser.parse(StdinInput(text='[{"type":"domain"}]'))
    assert result.success_count == 0
    assert result.error_count == 1


def test_normalizer_scales_percent_confidence():
    from cti_triage.normalize.engine import NormalizerEngine

    raw = RawIoC(
        raw_value="evil.com",
        suggested_type=IoCType.DOMAIN,
        source=SourceRef(source_type="json", source_name="test"),
        source_confidence=91.0,
    )
    normalized = NormalizerEngine().normalize_one(raw)
    assert normalized.confidence == 0.91


def test_generic_json_parser_accepts_utf8_bom_bytes():
    parser = GenericJsonParser()
    payload = b"\xef\xbb\xbf[{\"value\":\"evil.com\",\"type\":\"domain\"}]"
    result = parser.parse(BytesInput(data=payload, name="feed.json"))
    assert result.error_count == 0
    assert result.success_count == 1


def test_ingest_registry_uses_bytesinput_extension_hint():
    from cti_triage.ingest.registry import IngestRegistry

    parser = IngestRegistry().select_parser(
        BytesInput(data=b"value,type\n1.2.3.4,ip\n", name="upload.csv")
    )
    assert parser is not None
    assert parser.source_type() == "csv"
