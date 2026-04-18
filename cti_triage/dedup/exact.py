"""정확 매칭 기반 중복 제거."""

from __future__ import annotations

from cti_triage.pipeline.protocols import DeduplicateResult
from cti_triage.types.ioc import NormalizedIoC


class ExactDeduplicator:
    def dedup(self, iocs: list[NormalizedIoC]) -> DeduplicateResult:
        seen: dict[tuple[str, str], int] = {}
        unique: list[NormalizedIoC] = []
        merge_log: list[tuple] = []
        duplicates_removed = 0

        for ioc in iocs:
            key = (ioc.ioc_type, ioc.value)
            if key in seen:
                idx = seen[key]
                primary = unique[idx]
                merged_ids = _merge_ioc(primary, ioc)
                if merged_ids:
                    merge_log.append((primary.id, merged_ids))
                duplicates_removed += 1
            else:
                seen[key] = len(unique)
                unique.append(ioc)

        return DeduplicateResult(
            unique=unique,
            duplicates_removed=duplicates_removed,
            merge_log=merge_log,
        )


def _merge_ioc(primary: NormalizedIoC, other: NormalizedIoC) -> list:
    """소스, 태그, 시간 범위, 신뢰도를 병합."""
    primary.sources.extend(other.sources)

    # 시간 범위 확장
    if other.first_seen < primary.first_seen:
        primary.first_seen = other.first_seen
    if other.last_seen > primary.last_seen:
        primary.last_seen = other.last_seen

    # 태그 유니온
    existing_tags = set(primary.tags)
    for tag in other.tags:
        if tag not in existing_tags:
            primary.tags.append(tag)
            existing_tags.add(tag)

    # 신뢰도 평균
    if primary.confidence is not None and other.confidence is not None:
        primary.confidence = (primary.confidence + other.confidence) / 2.0
    elif other.confidence is not None:
        primary.confidence = other.confidence

    _merge_extra(primary.extra, other.extra)

    return [other.id]


def _merge_extra(primary: dict, other: dict) -> None:
    for key, value in other.items():
        if key not in primary or primary[key] in (None, "", [], {}):
            primary[key] = value
            continue
        if isinstance(primary[key], list) and isinstance(value, list):
            existing = {str(item) for item in primary[key]}
            for item in value:
                if str(item) not in existing:
                    primary[key].append(item)
                    existing.add(str(item))
            continue
        if isinstance(primary[key], dict) and isinstance(value, dict):
            _merge_extra(primary[key], value)
