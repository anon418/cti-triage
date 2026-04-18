"""위협 행위자 클러스터링 — 태그/인프라 기반 프로파일 생성."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from uuid import uuid4

from cti_triage.types.ioc import IoCType, Severity, ScoredIoC
from cti_triage.types.profile import (
    HowProfile,
    Recommendation,
    RecommendationPriority,
    ThreatActorProfile,
    WhatProfile,
    WhenProfile,
    WhereProfile,
)

_GENERIC_TAGS = {"ids", "sn0int", "stix", "misp", "csv", "json", "stdin", "otx"}


class ProfileClusterer:
    def __init__(self, min_iocs_for_cluster: int = 3) -> None:
        self._min_iocs = min_iocs_for_cluster

    def generate_profiles(self, scored: list[ScoredIoC]) -> list[ThreatActorProfile]:
        # 태그별 그룹화
        tag_groups: dict[str, list[ScoredIoC]] = defaultdict(list)
        for item in scored:
            meaningful_tags = [t for t in item.ioc.tags if t.lower() not in _GENERIC_TAGS]
            if meaningful_tags:
                key = ",".join(sorted(meaningful_tags))
                tag_groups[key].append(item)
            else:
                tag_groups["untagged"].append(item)

        profiles: list[ThreatActorProfile] = []
        for tag_key, items in tag_groups.items():
            if len(items) < self._min_iocs:
                continue
            profile = self._build_profile(tag_key, items)
            profiles.append(profile)

        return profiles

    def _build_profile(self, tag_key: str, items: list[ScoredIoC]) -> ThreatActorProfile:
        tags = tag_key.split(",") if tag_key != "untagged" else []
        name = f"Cluster-{tags[0].upper()}" if tags else f"Cluster-{uuid4().hex[:6]}"

        # 인프라 추출
        infra: list[str] = []
        ioc_types_used: set[str] = set()
        ttps: set[str] = set()
        first_seen: datetime | None = None
        last_seen: datetime | None = None

        for item in items:
            ioc_types_used.add(item.ioc.ioc_type)
            for ttp in item.mitre_ttps:
                ttps.add(ttp)

            if item.ioc.ioc_type in (IoCType.IPV4, IoCType.IPV6):
                infra.append(item.ioc.value)
            elif item.ioc.ioc_type == IoCType.DOMAIN:
                infra.append(item.ioc.value)
            elif item.ioc.ioc_type == IoCType.URL:
                host = item.ioc.value.split("://")[-1].split("/")[0].split(":")[0]
                infra.append(host)

            if first_seen is None or item.ioc.first_seen < first_seen:
                first_seen = item.ioc.first_seen
            if last_seen is None or item.ioc.last_seen > last_seen:
                last_seen = item.ioc.last_seen

        # 캠페인 기간
        duration = None
        if first_seen and last_seen:
            duration = (last_seen - first_seen).days

        # 추천 생성
        recommendations = self._generate_recommendations(items, tags)

        # TTP 분리
        techniques = []
        tactics = []
        for ttp in ttps:
            if ":" in ttp:
                tid, tname = ttp.split(":", 1)
                techniques.append(tid.strip())
            else:
                techniques.append(ttp)

        avg_score = sum(i.score for i in items) / len(items) if items else 0
        confidence = min(1.0, avg_score / 100.0)

        return ThreatActorProfile(
            id=uuid4().hex,
            name=name,
            what=WhatProfile(ioc_types_used=sorted(ioc_types_used)),
            when_profile=WhenProfile(
                first_activity=first_seen,
                last_activity=last_seen,
                campaign_duration_days=duration,
            ),
            where_profile=WhereProfile(infrastructure=infra[:20]),
            how_profile=HowProfile(mitre_techniques=sorted(techniques)),
            confidence=confidence,
            ioc_count=len(items),
            recommendations=recommendations,
            created_at=datetime.now(timezone.utc),
        )

    @staticmethod
    def _generate_recommendations(items: list[ScoredIoC], tags: list[str]) -> list[Recommendation]:
        recs: list[Recommendation] = []
        has_c2 = "c2" in tags
        has_ransomware = "ransomware" in tags
        has_critical = any(i.severity == Severity.CRITICAL for i in items)
        has_high = any(i.severity == Severity.HIGH for i in items)
        multi_source = any(len(i.ioc.sources) > 1 for i in items)
        has_hash = any(i.ioc.ioc_type in (IoCType.HASH_MD5, IoCType.HASH_SHA1, IoCType.HASH_SHA256) for i in items)

        if (has_critical or has_high) and has_c2:
            recs.append(Recommendation(
                priority=RecommendationPriority.IMMEDIATE,
                category="차단",
                action="C2 인프라 즉시 차단",
                detail="방화벽/프록시에서 관련 IP/도메인 차단 규칙 추가",
            ))

        if multi_source:
            recs.append(Recommendation(
                priority=RecommendationPriority.HIGH,
                category="헌팅",
                action="지속성 메커니즘 헌팅",
                detail="다중 소스에서 관측된 IoC — 내부 침투 여부 EDR 로그 확인",
            ))

        if has_hash and has_ransomware:
            recs.append(Recommendation(
                priority=RecommendationPriority.IMMEDIATE,
                category="격리",
                action="랜섬웨어 격리 절차 시작",
                detail="감염 의심 호스트 네트워크 분리, 백업 무결성 확인",
            ))

        return recs
