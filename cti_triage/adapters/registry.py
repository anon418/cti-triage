"""collector 레지스트리와 실행기."""

from __future__ import annotations

from cti_triage.adapters.base import CollectionRequest, CollectionResult, Collector


class AdapterRegistry:
    def __init__(self, collectors: list[Collector] | None = None) -> None:
        self._collectors = collectors or []

    def register(self, collector: Collector) -> None:
        self._collectors.append(collector)

    def names(self) -> list[str]:
        return [collector.name() for collector in self._collectors]

    def collect(
        self,
        request: CollectionRequest,
        enabled: set[str] | None = None,
    ) -> CollectionResult:
        combined = CollectionResult()
        for collector in self._collectors:
            if enabled is not None and collector.name() not in enabled:
                continue
            partial = collector.collect(request)
            combined.items.extend(partial.items)
            combined.errors.extend(partial.errors)
        return combined
