"""파이프라인 end-to-end 테스트."""

from __future__ import annotations

from pathlib import Path

from cti_triage.pipeline.engine import Pipeline
from cti_triage.pipeline.protocols import BytesInput, FileInput, StdinInput
from cti_triage.provenance.tracker import ProvenanceTracker
from cti_triage.storage.sqlite import SqliteHistory
from cti_triage.types.config import AppConfig
from cti_triage.types.ioc import (
    IoCType,
    NormalizedIoC,
    ScoredIoC,
    ScoreBreakdown,
    Severity,
    SourceRef,
)
from cti_triage.types.provenance import ProvenanceAction


def test_pipeline_end_to_end_text():
    pipeline = Pipeline(AppConfig())
    output = pipeline.run([(StdinInput(text="1.2.3.4\nevil.com\nd41d8cd98f00b204e9800998ecf8427e\nCVE-2024-12345"), None)])
    assert output.stats.total_raw >= 4
    assert output.stats.final_count >= 3
    assert all(item.score > 0 for item in output.scored)
    assert all(a.score >= b.score for a, b in zip(output.scored, output.scored[1:]))


def test_pipeline_dedup():
    pipeline = Pipeline(AppConfig())
    output = pipeline.run([(StdinInput(text="1.2.3.4\n1.2.3.4\n1.2.3.4\nevil.com\nevil.com"), None)])
    assert output.stats.duplicates_removed >= 2
    assert output.stats.final_count <= 3


def test_pipeline_private_ip_filter():
    pipeline = Pipeline(AppConfig())
    output = pipeline.run([(StdinInput(text="192.168.1.1\n10.0.0.1\n127.0.0.1\n8.8.8.8"), None)])
    assert output.stats.noise_filtered >= 3
    noise_values = {item.value for item in output.noise}
    assert {"192.168.1.1", "10.0.0.1", "127.0.0.1"} <= noise_values


def test_pipeline_empty_input():
    pipeline = Pipeline(AppConfig())
    try:
        pipeline.run([(StdinInput(text=""), None)])
    except Exception:
        return
    raise AssertionError("빈 입력은 에러여야 함")


def test_pipeline_defanged_input():
    pipeline = Pipeline(AppConfig())
    output = pipeline.run([(StdinInput(text="hxxps://evil[.]com/payload\nevil[.]com\n1[.]2[.]3[.]4"), None)])
    assert output.stats.after_normalize > 0


def test_pipeline_batch_performance():
    lines = [f"{j}.{(i // 256) + 1}.{i % 256}.{j}" for i in range(1, 251) for j in range(1, 5)]
    pipeline = Pipeline(AppConfig())
    output = pipeline.run([(StdinInput(text="\n".join(lines)), None)])
    assert output.stats.total_raw > 500
    assert output.stats.processing_time_ms < 5000


def test_pipeline_with_storage(tmp_path):
    cfg = AppConfig()
    cfg.storage.enabled = True
    cfg.storage.sqlite_path = str(tmp_path / "history.db")
    pipeline = Pipeline(cfg)
    output = pipeline.run([(StdinInput(text="1.2.3.4\nevil.com\nd41d8cd98f00b204e9800998ecf8427e"), None)])
    assert output.stats.final_count > 0


def test_pipeline_with_profiling():
    cfg = AppConfig()
    cfg.profile.enabled = True
    cfg.profile.min_iocs_for_cluster = 2
    pipeline = Pipeline(cfg)
    output = pipeline.run([(StdinInput(text="1.2.3.4\n5.6.7.8\nevil.com\nbad.org\nmalware.xyz"), None)])
    assert output.stats.final_count > 0


def test_pipeline_json_file():
    fixture = Path("fixtures/sample_feed.json")
    if not fixture.exists():
        return
    pipeline = Pipeline(AppConfig())
    output = pipeline.run([(FileInput(path=fixture), "json")])
    assert output.stats.total_raw > 0
    assert output.stats.final_count > 0


def test_pipeline_csv_bytes_with_bom():
    pipeline = Pipeline(AppConfig())
    payload = (
        b"\xef\xbb\xbfvalue,type,source,tags,confidence\n"
        b"evil.com,domain,misp,c2,0.9\n"
    )
    output = pipeline.run([(BytesInput(data=payload, name="upload.csv"), None)])
    assert output.stats.total_raw == 1
    assert output.stats.final_count == 1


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


def test_storage_upsert():
    store = SqliteHistory.open_in_memory()
    fixed = NormalizedIoC(
        ioc_type=IoCType.IPV4,
        value="1.2.3.4",
        raw_value="1.2.3.4",
        sources=[SourceRef(source_type="test", source_name="test")],
        confidence=0.8,
    )
    first = ScoredIoC(
        ioc=fixed,
        score=50.0,
        severity=Severity.HIGH,
        score_breakdown=ScoreBreakdown(base_score=50.0, confidence_factor=1.0, reputation_factor=1.0),
    )
    second = first.model_copy(update={"score": 90.0})
    store.save_scored_batch([first])
    assert store.lookup_value("1.2.3.4").score == 50.0
    store.save_scored_batch([second])
    assert store.lookup_value("1.2.3.4").score == 90.0
    store.close()


def test_storage_cleanup():
    store = SqliteHistory.open_in_memory()
    scored = ScoredIoC(
        ioc=NormalizedIoC(
            ioc_type=IoCType.IPV4,
            value="1.2.3.4",
            raw_value="1.2.3.4",
            sources=[SourceRef(source_type="test", source_name="test")],
        ),
        score=60.0,
        severity=Severity.MEDIUM,
        score_breakdown=ScoreBreakdown(base_score=60.0, confidence_factor=1.0, reputation_factor=1.0),
    )
    store.save_scored_batch([scored])
    assert store.cleanup_old(365) == 0
    deleted = store.cleanup_old(0)
    assert deleted in (0, 1)
    store.close()


def test_pipeline_csv_with_arbitrary_headers():
    pipeline = Pipeline(AppConfig())
    payload = (
        b"case_id,description,owner\n"
        b"1,Observed evil.com contacting 8.8.8.8,alice\n"
    )
    output = pipeline.run([(BytesInput(data=payload, name="weird.csv"), None)])
    values = {item.ioc.value for item in output.scored}
    assert "evil.com" in values
    assert "8.8.8.8" in values


def test_pipeline_csv_multi_value_cells():
    pipeline = Pipeline(AppConfig())
    payload = (
        b"notes,feed\n"
        b'"evil.com; hxxps://bad[.]site/payload; admin@phish.com",custom\n'
    )
    output = pipeline.run([(BytesInput(data=payload, name="multi.csv"), None)])
    values = {item.ioc.value for item in output.scored}
    assert "evil.com" in values
    assert "https://bad.site/payload" in values
    assert "admin@phish.com" in values
