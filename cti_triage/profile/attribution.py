"""위협 행위자 귀속(Attribution) 엔진."""

from __future__ import annotations

from dataclasses import dataclass, field

from cti_triage.types.ioc import ScoredIoC


@dataclass
class ActorSignature:
    name: str
    ttps: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    infrastructure_patterns: list[str] = field(default_factory=list)
    ioc_type_preferences: list[str] = field(default_factory=list)
    base_weight: float = 1.0


@dataclass
class AttributionResult:
    actor_name: str
    confidence: float
    matched_ttps: list[str] = field(default_factory=list)
    matched_tags: list[str] = field(default_factory=list)


_BUILTIN_SIGNATURES: list[ActorSignature] = [
    ActorSignature(
        name="APT29",
        ttps=["T1071", "T1008", "T1087"],
        tags=["apt", "c2", "persistence"],
        base_weight=0.8,
    ),
    ActorSignature(
        name="APT28",
        ttps=["T1566", "T1598", "T1071"],
        tags=["apt", "phishing"],
        base_weight=0.8,
    ),
    ActorSignature(
        name="Lazarus",
        ttps=["T1566", "T1105", "T1059"],
        tags=["apt", "malware", "dropper"],
        base_weight=0.7,
    ),
    ActorSignature(
        name="Emotet",
        ttps=["T1566", "T1059", "T1071"],
        tags=["malware", "phishing", "dropper"],
        base_weight=0.6,
    ),
    ActorSignature(
        name="Generic Ransomware",
        ttps=["T1486", "T1531"],
        tags=["ransomware"],
        base_weight=0.5,
    ),
]

_MIN_THRESHOLD = 15.0


class AttributionEngine:
    def __init__(self, signatures: list[ActorSignature] | None = None) -> None:
        self._signatures = signatures or list(_BUILTIN_SIGNATURES)

    def attribute(self, scored: list[ScoredIoC]) -> list[AttributionResult]:
        # 전체 TTP/태그 수집
        all_ttps: set[str] = set()
        all_tags: set[str] = set()
        for item in scored:
            for ttp in item.mitre_ttps:
                tid = ttp.split(":")[0].strip() if ":" in ttp else ttp
                all_ttps.add(tid)
            for tag in item.ioc.tags:
                all_tags.add(tag.lower())

        results: list[AttributionResult] = []
        for sig in self._signatures:
            score = 0.0
            matched_ttps: list[str] = []
            matched_tags: list[str] = []

            for ttp in sig.ttps:
                if ttp in all_ttps:
                    score += 25.0
                    matched_ttps.append(ttp)

            for tag in sig.tags:
                if tag in all_tags:
                    score += 15.0
                    matched_tags.append(tag)

            if score < _MIN_THRESHOLD:
                continue

            max_possible = 25.0 * len(sig.ttps) + 15.0 * len(sig.tags)
            confidence = (score / max_possible * sig.base_weight) if max_possible > 0 else 0.0

            results.append(AttributionResult(
                actor_name=sig.name,
                confidence=min(1.0, confidence),
                matched_ttps=matched_ttps,
                matched_tags=matched_tags,
            ))

        results.sort(key=lambda r: r.confidence, reverse=True)
        return results

    def top_attribution(self, scored: list[ScoredIoC]) -> tuple[str, float] | None:
        results = self.attribute(scored)
        if results:
            return (results[0].actor_name, results[0].confidence)
        return None
