"""퍼지 매칭 기반 중복 제거."""

from __future__ import annotations

from collections import defaultdict

from cti_triage.pipeline.protocols import DeduplicateResult
from cti_triage.types.config import DedupConfig
from cti_triage.types.ioc import IoCType, NormalizedIoC

try:
    from rapidfuzz.distance import Levenshtein
    def _normalized_similarity(a: str, b: str) -> float:
        return Levenshtein.normalized_similarity(a, b)
except ImportError:
    def _normalized_similarity(a: str, b: str) -> float:
        """rapidfuzz 없을 때 폴백 — 순수 Python Levenshtein."""
        if a == b:
            return 1.0
        max_len = max(len(a), len(b))
        if max_len == 0:
            return 1.0
        # 간이 편집 거리
        m, n = len(a), len(b)
        dp = list(range(n + 1))
        for i in range(1, m + 1):
            prev = dp[0]
            dp[0] = i
            for j in range(1, n + 1):
                temp = dp[j]
                if a[i - 1] == b[j - 1]:
                    dp[j] = prev
                else:
                    dp[j] = 1 + min(prev, dp[j], dp[j - 1])
                prev = temp
        return 1.0 - dp[n] / max_len


_HASH_TYPES = {IoCType.HASH_MD5, IoCType.HASH_SHA1, IoCType.HASH_SHA256}


class FuzzyDeduplicator:
    def dedup(self, iocs: list[NormalizedIoC], config: DedupConfig) -> DeduplicateResult:
        threshold = config.fuzzy_threshold
        subnet_mask = config.ip_subnet_mask

        # 타입별 그룹화
        by_type: dict[IoCType, list[NormalizedIoC]] = defaultdict(list)
        for ioc in iocs:
            by_type[ioc.ioc_type].append(ioc)

        unique: list[NormalizedIoC] = []
        merge_log: list[tuple] = []
        duplicates_removed = 0

        for ioc_type, group in by_type.items():
            # 해시 타입은 정확 매칭만
            if ioc_type in _HASH_TYPES:
                unique.extend(group)
                continue

            clusters: list[NormalizedIoC] = []
            for ioc in group:
                merged = False
                for cluster in clusters:
                    if _is_similar(ioc, cluster, ioc_type, threshold, subnet_mask):
                        merged_ids = _merge_fuzzy(cluster, ioc)
                        merge_log.append((cluster.id, merged_ids))
                        duplicates_removed += 1
                        merged = True
                        break
                if not merged:
                    clusters.append(ioc)
            unique.extend(clusters)

        return DeduplicateResult(
            unique=unique,
            duplicates_removed=duplicates_removed,
            merge_log=merge_log,
        )


def _is_similar(
    a: NormalizedIoC, b: NormalizedIoC,
    ioc_type: IoCType, threshold: float, subnet_mask: int,
) -> bool:
    if ioc_type in (IoCType.IPV4, IoCType.IPV6):
        return _ip_subnet_similar(a.value, b.value, subnet_mask)
    return _normalized_similarity(a.value, b.value) >= threshold


def _ip_subnet_similar(a: str, b: str, mask_bits: int) -> bool:
    """동일 서브넷인지 비교."""
    try:
        a_int = _ipv4_to_int(a)
        b_int = _ipv4_to_int(b)
        if a_int is None or b_int is None:
            return a == b
        mask = (0xFFFFFFFF << (32 - mask_bits)) & 0xFFFFFFFF
        return (a_int & mask) == (b_int & mask)
    except Exception:
        return a == b


def _ipv4_to_int(ip: str) -> int | None:
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    try:
        result = 0
        for p in parts:
            octet = int(p)
            if not 0 <= octet <= 255:
                return None
            result = (result << 8) | octet
        return result
    except ValueError:
        return None


def _merge_fuzzy(primary: NormalizedIoC, other: NormalizedIoC) -> list:
    primary.sources.extend(other.sources)
    if other.first_seen < primary.first_seen:
        primary.first_seen = other.first_seen
    if other.last_seen > primary.last_seen:
        primary.last_seen = other.last_seen
    existing = set(primary.tags)
    for tag in other.tags:
        if tag not in existing:
            primary.tags.append(tag)
            existing.add(tag)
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
