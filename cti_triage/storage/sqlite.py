"""SQLite IoC 이력 저장소."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cti_triage.types.config import StorageConfig
from cti_triage.types.ioc import NormalizedIoC, ScoredIoC

_SCHEMA = """\
CREATE TABLE IF NOT EXISTS ioc_history (
    id TEXT PRIMARY KEY,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    score REAL,
    severity TEXT,
    source_count INTEGER,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    tags TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_ioc_value ON ioc_history(value);
CREATE INDEX IF NOT EXISTS idx_ioc_type ON ioc_history(ioc_type);
CREATE INDEX IF NOT EXISTS idx_last_seen ON ioc_history(last_seen);
"""

_UPSERT = """\
INSERT INTO ioc_history (id, ioc_type, value, score, severity, source_count,
                         first_seen, last_seen, tags)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    score = excluded.score,
    severity = excluded.severity,
    source_count = excluded.source_count,
    last_seen = excluded.last_seen,
    tags = excluded.tags
"""


@dataclass
class HistoryRecord:
    id: str
    ioc_type: str
    value: str
    score: float | None
    severity: str | None
    source_count: int | None
    first_seen: str
    last_seen: str
    tags: str | None


class SqliteHistory:
    def __init__(self, config: StorageConfig) -> None:
        self._path = config.sqlite_path
        self._retention = config.retention_days
        self._conn = sqlite3.connect(self._path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @classmethod
    def open_in_memory(cls) -> "SqliteHistory":
        """테스트용 in-memory DB."""
        config = StorageConfig(enabled=True, sqlite_path=":memory:")
        return cls(config)

    def _init_schema(self) -> None:
        self._conn.executescript(_SCHEMA)

    def save_scored_batch(self, scored: list[ScoredIoC]) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._conn:
            for s in scored:
                ioc = s.ioc
                self._conn.execute(_UPSERT, (
                    str(ioc.id),
                    ioc.ioc_type.value,
                    ioc.value,
                    s.score,
                    s.severity.value,
                    len(ioc.sources),
                    ioc.first_seen.isoformat(),
                    now,
                    ",".join(ioc.tags) if ioc.tags else None,
                ))
        return len(scored)

    def lookup_value(self, value: str) -> HistoryRecord | None:
        row = self._conn.execute(
            "SELECT * FROM ioc_history WHERE value = ?", (value,)
        ).fetchone()
        return _row_to_record(row) if row else None

    def count_history_matches(self, iocs: list[NormalizedIoC]) -> int:
        if not iocs:
            return 0
        values = [ioc.value for ioc in iocs]
        placeholders = ",".join("?" for _ in values)
        row = self._conn.execute(
            f"SELECT COUNT(*) FROM ioc_history WHERE value IN ({placeholders})",
            values,
        ).fetchone()
        return row[0]

    def cleanup_old(self, retention_days: int | None = None) -> int:
        days = retention_days or self._retention
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        cursor = self._conn.execute(
            "DELETE FROM ioc_history WHERE last_seen < ?", (cutoff,)
        )
        self._conn.commit()
        return cursor.rowcount

    def total_count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM ioc_history").fetchone()[0]

    def severity_distribution(self) -> dict[str, int]:
        rows = self._conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM ioc_history GROUP BY severity"
        ).fetchall()
        return {row["severity"]: row["cnt"] for row in rows}

    def type_distribution(self) -> dict[str, int]:
        rows = self._conn.execute(
            "SELECT ioc_type, COUNT(*) as cnt FROM ioc_history GROUP BY ioc_type"
        ).fetchall()
        return {row["ioc_type"]: row["cnt"] for row in rows}

    def recent_high_severity(self, limit: int = 10) -> list[HistoryRecord]:
        rows = self._conn.execute(
            "SELECT * FROM ioc_history ORDER BY score DESC, last_seen DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [_row_to_record(r) for r in rows]

    def close(self) -> None:
        self._conn.close()


def _row_to_record(row: sqlite3.Row) -> HistoryRecord:
    return HistoryRecord(
        id=row["id"],
        ioc_type=row["ioc_type"],
        value=row["value"],
        score=row["score"],
        severity=row["severity"],
        source_count=row["source_count"],
        first_seen=row["first_seen"],
        last_seen=row["last_seen"],
        tags=row["tags"],
    )
