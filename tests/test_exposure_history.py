"""Exposure history retention and delete tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from cti_triage.storage.exposure_history import ExposureHistory
from cti_triage.types.exposure import ExposureReport


def _sample_report() -> ExposureReport:
    return ExposureReport(target_domain="example.com")


def test_exposure_history_cleanup_old_removes_expired():
    history = ExposureHistory.open_in_memory()
    try:
        report_id = history.save(_sample_report(), markdown="# report")
        old_saved_at = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        with history._conn:
            history._conn.execute(
                "UPDATE exposure_reports SET saved_at = ? WHERE id = ?",
                (old_saved_at, report_id),
            )

        removed = history.cleanup_old(7)
        assert removed == 1
        assert history.get(report_id) is None
    finally:
        history.close()


def test_exposure_history_delete_removes_record():
    history = ExposureHistory.open_in_memory()
    try:
        report_id = history.save(_sample_report(), markdown=json.dumps({"ok": True}))
        assert history.delete(report_id) is True
        assert history.get(report_id) is None
        assert history.delete(report_id) is False
    finally:
        history.close()
