"""SQLite history for generated exposure reports."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from cti_triage.output.exposure_markdown import ExposureMarkdownRenderer
from cti_triage.types.exposure import ExposureReport

_SCHEMA = """\
CREATE TABLE IF NOT EXISTS exposure_reports (
    id TEXT PRIMARY KEY,
    target_domain TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    saved_at TEXT NOT NULL,
    evidence_count INTEGER NOT NULL,
    credential_leaks INTEGER NOT NULL,
    phishing_findings INTEGER NOT NULL,
    infra_findings INTEGER NOT NULL,
    stats_json TEXT NOT NULL,
    report_json TEXT NOT NULL,
    markdown TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exposure_reports_target ON exposure_reports(target_domain);
CREATE INDEX IF NOT EXISTS idx_exposure_reports_saved_at ON exposure_reports(saved_at);
"""


@dataclass
class ExposureHistorySummary:
    id: str
    target_domain: str
    generated_at: str
    saved_at: str
    evidence_count: int
    credential_leaks: int
    phishing_findings: int
    infra_findings: int


@dataclass
class ExposureHistoryRecord:
    summary: ExposureHistorySummary
    report: dict
    markdown: str


class ExposureHistory:
    def __init__(self, sqlite_path: str) -> None:
        self._path = sqlite_path
        if sqlite_path != ":memory:":
            Path(sqlite_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(sqlite_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)

    @classmethod
    def open_in_memory(cls) -> "ExposureHistory":
        return cls(":memory:")

    def save(self, report: ExposureReport, markdown: str | None = None) -> str:
        report_id = str(uuid4())
        rendered = markdown if markdown is not None else ExposureMarkdownRenderer().render(report)
        saved_at = datetime.now(timezone.utc).isoformat()
        stats = report.stats
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO exposure_reports (
                    id, target_domain, generated_at, saved_at, evidence_count,
                    credential_leaks, phishing_findings, infra_findings,
                    stats_json, report_json, markdown
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    report.target_domain,
                    report.generated_at.isoformat(),
                    saved_at,
                    stats.total_evidence,
                    stats.credential_leaks,
                    stats.phishing_findings,
                    stats.infra_findings + stats.session_cookie_findings,
                    json.dumps(stats.model_dump(mode="json"), ensure_ascii=False),
                    json.dumps(report.model_dump(mode="json"), ensure_ascii=False),
                    rendered,
                ),
            )
        return report_id

    def list(self, target_domain: str | None = None, limit: int = 50) -> list[ExposureHistorySummary]:
        limit = max(1, min(limit, 500))
        if target_domain:
            rows = self._conn.execute(
                """
                SELECT * FROM exposure_reports
                WHERE target_domain = ?
                ORDER BY saved_at DESC
                LIMIT ?
                """,
                (target_domain.lower().rstrip("."), limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM exposure_reports ORDER BY saved_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_summary_from_row(row) for row in rows]

    def get(self, report_id: str) -> ExposureHistoryRecord | None:
        row = self._conn.execute(
            "SELECT * FROM exposure_reports WHERE id = ?",
            (report_id,),
        ).fetchone()
        if row is None:
            return None
        return ExposureHistoryRecord(
            summary=_summary_from_row(row),
            report=json.loads(row["report_json"]),
            markdown=row["markdown"],
        )

    def delete(self, report_id: str) -> bool:
        with self._conn:
            cursor = self._conn.execute(
                "DELETE FROM exposure_reports WHERE id = ?",
                (report_id,),
            )
        return cursor.rowcount > 0

    def cleanup_old(self, retention_days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(retention_days, 0))).isoformat()
        with self._conn:
            cursor = self._conn.execute(
                "DELETE FROM exposure_reports WHERE saved_at < ?",
                (cutoff,),
            )
        return cursor.rowcount

    def close(self) -> None:
        self._conn.close()


def _summary_from_row(row: sqlite3.Row) -> ExposureHistorySummary:
    return ExposureHistorySummary(
        id=row["id"],
        target_domain=row["target_domain"],
        generated_at=row["generated_at"],
        saved_at=row["saved_at"],
        evidence_count=row["evidence_count"],
        credential_leaks=row["credential_leaks"],
        phishing_findings=row["phishing_findings"],
        infra_findings=row["infra_findings"],
    )
