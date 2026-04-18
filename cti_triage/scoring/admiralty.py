"""Admiralty Code (NATO 6x6) 평가."""

from __future__ import annotations

from cti_triage.types.config import InformationCredibility, SourceReliability, SourcesConfig
from cti_triage.types.ioc import NormalizedIoC, ScoredIoC

_R_FACTOR: dict[SourceReliability, float] = {
    SourceReliability.A: 1.15,
    SourceReliability.B: 1.05,
    SourceReliability.C: 1.00,
    SourceReliability.D: 0.90,
    SourceReliability.E: 0.75,
    SourceReliability.F: 0.85,
}

_C_FACTOR: dict[InformationCredibility, float] = {
    InformationCredibility.CONFIRMED: 1.10,
    InformationCredibility.PROBABLY_TRUE: 1.05,
    InformationCredibility.POSSIBLY_TRUE: 1.00,
    InformationCredibility.DOUBTFUL: 0.90,
    InformationCredibility.IMPROBABLE: 0.70,
    InformationCredibility.CANNOT_JUDGE: 0.90,
}


class AdmiraltyEvaluator:
    def evaluate_reliability(
        self, ioc: NormalizedIoC, sources_config: SourcesConfig, default_rep: float = 0.5,
    ) -> SourceReliability:
        if not ioc.sources:
            avg_rep = default_rep
        else:
            avg_rep = sum(
                sources_config.reputation.get(s.source_type)
                or sources_config.reputation.get(s.source_name)
                or default_rep
                for s in ioc.sources
            ) / len(ioc.sources)

        if avg_rep >= 0.9:
            return SourceReliability.A
        if avg_rep >= 0.7:
            return SourceReliability.B
        if avg_rep >= 0.5:
            return SourceReliability.C
        if avg_rep >= 0.3:
            return SourceReliability.D
        if avg_rep >= 0.1:
            return SourceReliability.E
        return SourceReliability.F

    def evaluate_credibility(self, ioc: NormalizedIoC) -> InformationCredibility:
        confidence = ioc.confidence or 0.0
        num_sources = len(ioc.sources)

        if num_sources >= 3 and confidence >= 0.7:
            return InformationCredibility.CONFIRMED
        if num_sources >= 2 or confidence >= 0.8:
            return InformationCredibility.PROBABLY_TRUE
        if num_sources >= 1 and confidence >= 0.5:
            return InformationCredibility.POSSIBLY_TRUE
        if confidence >= 0.3:
            return InformationCredibility.DOUBTFUL
        if confidence < 0.2:
            return InformationCredibility.IMPROBABLE
        return InformationCredibility.CANNOT_JUDGE

    def evaluate(
        self, ioc: NormalizedIoC, sources_config: SourcesConfig, default_rep: float = 0.5,
    ) -> "AdmiraltyRating":
        reliability = self.evaluate_reliability(ioc, sources_config, default_rep)
        credibility = self.evaluate_credibility(ioc)
        r_factor = _R_FACTOR[reliability]
        c_factor = _C_FACTOR[credibility]

        return AdmiraltyRating(
            reliability=reliability,
            credibility=credibility,
            code=f"{reliability.value}{credibility.value}",
            score_modifier=r_factor * c_factor,
        )

    def evaluate_batch(
        self, scored: list[ScoredIoC], sources_config: SourcesConfig, default_rep: float = 0.5,
    ) -> int:
        count = 0
        for item in scored:
            rating = self.evaluate(item.ioc, sources_config, default_rep)
            item.score = max(0.0, min(100.0, item.score * rating.score_modifier))
            item.ioc.extra["admiralty_code"] = rating.code
            count += 1
        return count


class AdmiraltyRating:
    def __init__(
        self,
        reliability: SourceReliability,
        credibility: InformationCredibility,
        code: str,
        score_modifier: float,
    ) -> None:
        self.reliability = reliability
        self.credibility = credibility
        self.code = code
        self.score_modifier = score_modifier
