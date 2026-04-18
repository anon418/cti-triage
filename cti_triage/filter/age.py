"""Age 기반 노이즈 필터 — 오래된 IoC 제거."""

from __future__ import annotations

from datetime import datetime, timezone

from cti_triage.types.ioc import NormalizedIoC


class AgeFilter:
    def __init__(self, max_age_days: int = 90) -> None:
        self._max_age_days = max_age_days

    def name(self) -> str:
        return "age"

    def check(self, ioc: NormalizedIoC) -> str | None:
        if self._max_age_days <= 0:
            return None
        now = datetime.now(timezone.utc)
        age_days = (now - ioc.last_seen).days
        if age_days > self._max_age_days:
            return f"{age_days}일 경과 (임계값: {self._max_age_days}일)"
        return None
