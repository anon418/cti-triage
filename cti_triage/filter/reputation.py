"""소스 평판 기반 노이즈 필터."""

from __future__ import annotations

from cti_triage.types.ioc import NormalizedIoC


class ReputationFilter:
    def __init__(
        self,
        source_reputations: dict[str, float],
        threshold: float = 0.3,
        default_reputation: float = 0.5,
    ) -> None:
        self._reputations = source_reputations
        self._threshold = threshold
        self._default = default_reputation

    def name(self) -> str:
        return "reputation"

    def check(self, ioc: NormalizedIoC) -> str | None:
        if self._threshold <= 0:
            return None
        if not ioc.sources:
            return None

        known_reps = [
            self._reputations[s.source_type]
            for s in ioc.sources
            if s.source_type in self._reputations
        ]
        if known_reps:
            max_rep = max(known_reps)
        else:
            max_rep = self._default

        if max_rep < self._threshold:
            return f"소스 평판 부족 (최고: {max_rep:.2f}, 임계값: {self._threshold:.2f})"
        return None
