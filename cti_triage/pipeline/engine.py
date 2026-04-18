"""파이프라인 엔진.
9단계: Ingest → Normalize → Dedup → Filter → Score → MITRE → Admiralty → Profile → Storage → Sort
"""

from __future__ import annotations

import logging
import time

from cti_triage.dedup.exact import ExactDeduplicator
from cti_triage.dedup.fuzzy import FuzzyDeduplicator
from cti_triage.filter.age import AgeFilter
from cti_triage.filter.allowlist import AllowlistFilter
from cti_triage.filter.reputation import ReputationFilter
from cti_triage.ingest.registry import IngestRegistry
from cti_triage.normalize.engine import NormalizerEngine
from cti_triage.pipeline.protocols import FilterChain, IngestInput, ScoreResult
from cti_triage.profile.cluster import ProfileClusterer
from cti_triage.scoring.admiralty import AdmiraltyEvaluator
from cti_triage.scoring.context import MitreMapper
from cti_triage.scoring.heuristic import HeuristicScorer
from cti_triage.types.config import AppConfig
from cti_triage.types.error import TriageError
from cti_triage.types.ioc import ScoredIoC
from cti_triage.types.output import PipelineOutput, PipelineStats

logger = logging.getLogger(__name__)


class Pipeline:
    def __init__(self, config: AppConfig) -> None:
        self.config = config

    def run(
        self, inputs: list[tuple[IngestInput, str | None]],
    ) -> PipelineOutput:
        """전체 파이프라인 실행. 빈 입력 시 TriageError."""
        if not inputs:
            raise TriageError("입력이 비어있습니다")

        start = time.monotonic()
        stats = PipelineStats()

        # 1. Ingest
        registry = IngestRegistry()
        raw_result = registry.ingest_all(inputs)
        stats.total_raw = raw_result.success_count
        stats.parse_errors = raw_result.error_count
        for err in raw_result.errors:
            logger.warning("파싱 오류: %s — %s", err.input_hint, err.error)

        if not raw_result.items:
            raise TriageError(
                f"파싱된 IoC가 없습니다 (오류 {raw_result.error_count}건)"
            )

        # 2. Normalize
        normalizer = NormalizerEngine()
        norm_result = normalizer.normalize_batch(raw_result.items)
        stats.after_normalize = norm_result.success_count
        stats.normalize_errors = norm_result.error_count
        normalized = norm_result.items

        # 3. Dedup — Exact
        dedup_exact = ExactDeduplicator()
        dedup_result = dedup_exact.dedup(normalized)
        stats.duplicates_removed = dedup_result.duplicates_removed
        normalized = dedup_result.unique

        # 3b. Dedup — Fuzzy (설정에 따라)
        if self.config.dedup.strategy in ("fuzzy", "both"):
            dedup_fuzzy = FuzzyDeduplicator()
            fuzzy_result = dedup_fuzzy.dedup(normalized, self.config.dedup)
            stats.fuzzy_merged = fuzzy_result.duplicates_removed
            normalized = fuzzy_result.unique

        # 4. Filter Chain
        filters = []
        filters.append(AllowlistFilter(
            self.config.filter.allowlist.builtin,
            self.config.filter.allowlist.entries,
        ))
        if self.config.filter.max_age_days > 0:
            filters.append(AgeFilter(self.config.filter.max_age_days))
        if self.config.sources.reputation:
            filters.append(ReputationFilter(
                self.config.sources.reputation,
                self.config.scoring.min_confidence,
                self.config.filter.default_source_reputation,
            ))
        chain = FilterChain(filters)
        filter_result = chain.apply(normalized)
        stats.noise_filtered = len(filter_result.filtered)
        stats.age_filtered = filter_result.stats.age_filtered
        stats.reputation_filtered = filter_result.stats.reputation_filtered

        # 5. Score
        scorer = HeuristicScorer()
        scored: list[ScoredIoC] = []
        for ioc in filter_result.passed:
            result: ScoreResult = scorer.score(ioc, self.config.scoring)
            scored.append(ScoredIoC(
                ioc=ioc,
                score=result.score,
                severity=result.severity,
                score_breakdown=result.breakdown,
            ))

        # 5b. LLM Enrichment (설정 시)
        if self.config.llm.enabled:
            try:
                import asyncio
                from cti_triage.scoring.llm import LlmEnricher

                enricher = LlmEnricher(self.config.llm)
                enrichments = asyncio.get_event_loop().run_until_complete(
                    enricher.enrich_batch(scored)
                ) if scored else []
                for s, e in zip(scored, enrichments):
                    if e.summary:
                        s.llm_summary = e.summary
                    if e.confidence > 0:
                        s.score = min(100.0, s.score * (0.5 + 0.5 * e.confidence))
                stats.llm_enriched = len(enrichments)
                stats.llm_tokens = enricher.stats.tokens_used
                stats.llm_cache_hits = enricher.stats.cached_hits
            except Exception as e:
                logger.warning("LLM 풍부화 실패 (파이프라인 계속 진행): %s", e)

        # 6. MITRE Map
        mapper = MitreMapper()
        stats.mitre_mapped = mapper.map_batch(scored)

        # 6b. Admiralty
        evaluator = AdmiraltyEvaluator()
        evaluator.evaluate_batch(
            scored, self.config.sources, self.config.filter.default_source_reputation,
        )

        # 7. Profile (설정 시)
        profiles = []
        if self.config.profile.enabled:
            clusterer = ProfileClusterer(self.config.profile.min_iocs_for_cluster)
            profiles = clusterer.generate_profiles(scored)
            stats.profiles_generated = len(profiles)

        # 8. Storage (설정 시)
        if self.config.storage.enabled:
            try:
                from cti_triage.storage.sqlite import SqliteHistory

                history = SqliteHistory(self.config.storage)
                stats.history_matches = history.count_history_matches(
                    [s.ioc for s in scored]
                )
                history.save_scored_batch(scored)
                history.close()
            except Exception as e:
                logger.error("Storage 오류: %s", e)

        # 9. Sort — 점수 내림차순
        scored.sort(key=lambda s: s.score, reverse=True)

        stats.final_count = len(scored)
        stats.processing_time_ms = int((time.monotonic() - start) * 1000)

        return PipelineOutput(
            scored=scored,
            noise=filter_result.filtered,
            stats=stats,
            profiles=profiles,
        )
