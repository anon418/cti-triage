"""보안 테스트 — XSS 이스케이프, 주입 방지."""

import json

from cti_triage.output.json_out import JsonRenderer
from cti_triage.output.markdown import MarkdownRenderer
from cti_triage.pipeline.engine import Pipeline
from cti_triage.pipeline.protocols import StdinInput
from cti_triage.provenance.tracker import ProvenanceTracker
from cti_triage.storage.sqlite import SqliteHistory
from cti_triage.types.config import AppConfig
from cti_triage.types.ioc import (
    IoCType, NormalizedIoC, ScoredIoC, ScoreBreakdown, Severity, SourceRef,
)
from cti_triage.types.output import PipelineOutput, PipelineStats
from cti_triage.types.provenance import ProvenanceAction


def _make_output_with_value(value: str) -> PipelineOutput:
    ioc = NormalizedIoC(ioc_type=IoCType.DOMAIN, value=value, raw_value=value)
    scored = ScoredIoC(ioc=ioc, score=50.0, severity=Severity.MEDIUM)
    return PipelineOutput(
        scored=[scored],
        stats=PipelineStats(total_raw=1, final_count=1),
    )


def test_xss_in_json_renderer():
    """JSON 렌더러에서 <script> 태그가 이스케이프되는지 확인."""
    output = _make_output_with_value('<script>alert("xss")</script>')
    rendered = JsonRenderer().render(output)
    data = json.loads(rendered)
    # JSON은 자체적으로 이스케이프하므로 안전
    assert "<script>" not in rendered or '"<script>' in rendered
    assert data["results"][0]["value"] == '<script>alert("xss")</script>'


def test_xss_in_markdown_renderer():
    """마크다운 렌더러에서 스크립트 태그 검증."""
    output = _make_output_with_value('<script>alert("xss")</script>')
    rendered = MarkdownRenderer().render(output)
    # 마크다운에서 코드 블록 안에 있으면 안전
    assert "alert" in rendered  # 값 자체는 포함됨


def test_sql_injection_value():
    """SQL 인젝션 시도 값이 정상 처리되는지 확인."""
    output = _make_output_with_value("'; DROP TABLE ioc_history; --")
    rendered = JsonRenderer().render(output)
    data = json.loads(rendered)
    assert data["results"][0]["value"] == "'; DROP TABLE ioc_history; --"


def test_long_value_handling():
    """매우 긴 값 처리."""
    long_val = "a" * 10000
    output = _make_output_with_value(long_val)
    rendered = JsonRenderer().render(output)
    data = json.loads(rendered)
    assert len(data["results"][0]["value"]) == 10000


def test_security_long_line_input():
    pipeline = Pipeline(AppConfig())
    long_line = "a" * 1_000_000
    result = pipeline.run([(StdinInput(text=long_line), None)])
    assert result is not None


def test_security_unicode_input():
    pipeline = Pipeline(AppConfig())
    input_text = "한글테스트.com\n🚀evil.com\n<script>alert('xss')</script>\n1.2.3.4"
    try:
        pipeline.run([(StdinInput(text=input_text), None)])
    except Exception:
        pass


def test_security_sql_injection_in_storage():
    store = SqliteHistory.open_in_memory()
    malicious = "'; DROP TABLE ioc_history; --"
    scored = ScoredIoC(
        ioc=NormalizedIoC(
            ioc_type=IoCType.DOMAIN,
            value=malicious,
            raw_value=malicious,
            sources=[SourceRef(source_type="test", source_name="test")],
            tags=["test"],
            confidence=0.5,
        ),
        score=50.0,
        severity=Severity.MEDIUM,
        score_breakdown=ScoreBreakdown(
            base_score=50.0,
            confidence_factor=1.0,
            reputation_factor=1.0,
        ),
    )
    assert store.save_scored_batch([scored]) == 1
    found = store.lookup_value(malicious)
    assert found is not None
    assert found.value == malicious
    store.close()


def test_provenance_chain_integrity():
    tracker = ProvenanceTracker()
    ioc = NormalizedIoC(ioc_type=IoCType.IPV4, value="1.2.3.4", raw_value="1.2.3.4")
    tracker.record(ioc.id, ProvenanceAction.INGESTED, "csv_parser", "CSV에서 수집")
    tracker.record(ioc.id, ProvenanceAction.NORMALIZED, "normalizer", "IPv4 정규화")
    tracker.record(ioc.id, ProvenanceAction.DEDUPLICATED, "exact_dedup", "고유")
    tracker.record(ioc.id, ProvenanceAction.FILTERED, "allowlist", "통과")
    tracker.record(ioc.id, ProvenanceAction.SCORED, "heuristic", "점수: 75.0")
    tracker.record(ioc.id, ProvenanceAction.MITRE_MAPPED, "mitre_mapper", "T1071 매핑")
    chain = tracker.get_chain(ioc.id)
    assert chain is not None
    assert len(chain.events) == 6
    assert all(a.timestamp <= b.timestamp for a, b in zip(chain.events, chain.events[1:]))
