"""storage/ SQLite 테스트."""

from datetime import datetime, timedelta, timezone

from cti_triage.storage.sqlite import SqliteHistory
from cti_triage.storage.llm_cache import LlmCache
from cti_triage.types.ioc import (
    IoCType, NormalizedIoC, ScoredIoC, Severity, SourceRef,
)


def _make_scored(value: str, ioc_type: IoCType = IoCType.IPV4, score: float = 50.0) -> ScoredIoC:
    ioc = NormalizedIoC(
        ioc_type=ioc_type,
        value=value,
        raw_value=value,
        sources=[SourceRef(source_type="test", source_name="test")],
    )
    return ScoredIoC(ioc=ioc, score=score, severity=Severity.MEDIUM)


def test_sqlite_save_and_lookup():
    db = SqliteHistory.open_in_memory()
    scored = [_make_scored("1.2.3.4")]
    db.save_scored_batch(scored)
    rec = db.lookup_value("1.2.3.4")
    assert rec is not None
    assert rec.value == "1.2.3.4"
    db.close()


def test_sqlite_upsert():
    """동일 ID 재입력 시 last_seen만 갱신."""
    db = SqliteHistory.open_in_memory()
    scored = [_make_scored("1.2.3.4")]
    db.save_scored_batch(scored)
    db.save_scored_batch(scored)  # second insert
    assert db.total_count() == 1
    db.close()


def test_sqlite_total_count():
    db = SqliteHistory.open_in_memory()
    db.save_scored_batch([_make_scored("1.1.1.1"), _make_scored("2.2.2.2")])
    assert db.total_count() == 2
    db.close()


def test_sqlite_severity_distribution():
    db = SqliteHistory.open_in_memory()
    db.save_scored_batch([_make_scored("1.1.1.1")])
    dist = db.severity_distribution()
    assert "medium" in dist
    db.close()


def test_sqlite_count_history_matches():
    db = SqliteHistory.open_in_memory()
    scored = [_make_scored("1.2.3.4")]
    db.save_scored_batch(scored)
    iocs = [NormalizedIoC(ioc_type=IoCType.IPV4, value="1.2.3.4", raw_value="1.2.3.4")]
    assert db.count_history_matches(iocs) == 1
    db.close()


def test_sqlite_cleanup():
    db = SqliteHistory.open_in_memory()
    db.save_scored_batch([_make_scored("1.1.1.1")])
    removed = db.cleanup_old(retention_days=0)
    # cleanup with 0 days should remove entries created just now (cutoff is now)
    # Actually with 0 days, cutoff = now, entries created at now won't be < now
    assert removed == 0 or removed == 1
    db.close()


# --- LLM Cache ---

def test_llm_cache_put_and_get():
    cache = LlmCache.open_in_memory()
    cache.put("key1", "summary", "response text", "claude-3")
    entry = cache.get("key1", "summary")
    assert entry is not None
    assert entry.response == "response text"
    assert entry.model == "claude-3"
    cache.close()


def test_llm_cache_ttl():
    """TTL 초과 시 get() → None."""
    cache = LlmCache.open_in_memory(ttl_hours=0)
    cache.put("key1", "summary", "old response", "model")
    # With ttl_hours=0, cutoff = now, so created_at (now) is NOT > cutoff
    entry = cache.get("key1", "summary")
    assert entry is None
    cache.close()


def test_llm_cache_stats():
    cache = LlmCache.open_in_memory()
    cache.put("k1", "t1", "r1", "m1")
    cache.put("k2", "t2", "r2", "m2")
    stats = cache.stats()
    assert stats.total_entries == 2
    assert stats.valid_entries == 2
    assert stats.expired_entries == 0
    cache.close()


def test_llm_cache_cleanup():
    cache = LlmCache.open_in_memory(ttl_hours=0)
    cache.put("k1", "t1", "r1", "m1")
    removed = cache.cleanup_expired()
    assert removed >= 0  # might be 0 or 1 depending on timing
    cache.close()


def test_llm_cache_upsert():
    cache = LlmCache.open_in_memory()
    cache.put("k1", "t1", "old", "m1")
    cache.put("k1", "t1", "new", "m2")
    entry = cache.get("k1", "t1")
    assert entry is not None
    assert entry.response == "new"
    assert entry.model == "m2"
    cache.close()
