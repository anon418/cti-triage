"""Experimental LLM enrichment.

This surface is optional, off by default, and outside the current core product path.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass

from cti_triage.types.config import LlmConfig
from cti_triage.types.error import LlmApiError
from cti_triage.types.ioc import IoCType, ScoredIoC

logger = logging.getLogger(__name__)


@dataclass
class EnrichmentResult:
    summary: str = ""
    threat_context: str = ""
    actions: str = ""
    confidence: float = 0.0


@dataclass
class EnrichmentStats:
    total_processed: int = 0
    cached_hits: int = 0
    api_calls: int = 0
    tokens_used: int = 0


_DEFAULT_SYSTEM_PROMPT = (
    "You are a CTI analyst. Analyze the given IoC and provide: "
    "1) SUMMARY: brief description, "
    "2) THREAT_CONTEXT: known associations, "
    "3) ACTIONS: recommended response actions, "
    "4) CONFIDENCE: 0.0-1.0 assessment confidence."
)


class LlmEnricher:
    def __init__(self, config: LlmConfig) -> None:
        self._config = config
        self._api_key: str | None = None
        self._cache = None
        self._stats = EnrichmentStats()

        if config.enabled and config.provider == "claude":
            self._api_key = os.environ.get(config.api_key_env)
            if not self._api_key:
                raise LlmApiError(f"missing environment variable: {config.api_key_env}")

        if config.enabled and config.cache_ttl_hours > 0:
            try:
                from cti_triage.storage.llm_cache import LlmCache

                self._cache = LlmCache(ttl_hours=config.cache_ttl_hours)
            except Exception as e:
                logger.warning("LLM cache init failed, continuing without cache: %s", e)

    @property
    def stats(self) -> EnrichmentStats:
        return self._stats

    async def enrich_batch(self, scored: list[ScoredIoC]) -> list[EnrichmentResult]:
        results: list[EnrichmentResult] = []
        for item in scored:
            results.append(await self.enrich_one(item))
        return results

    async def enrich_one(self, scored: ScoredIoC) -> EnrichmentResult:
        self._stats.total_processed += 1
        prompt = self._build_prompt(scored)
        cache_key = self._cache_key(scored)

        if self._cache:
            cached = self._cache.get(cache_key, "ioc_enrichment")
            if cached:
                self._stats.cached_hits += 1
                return self._parse_response(cached.response)

        response_text = self._offline_fallback(scored, prompt)
        if self._cache:
            self._cache.put(
                key=cache_key,
                prompt_type="ioc_enrichment",
                response=response_text,
                model=self._config.model,
                token_count=0,
            )
        return self._parse_response(response_text)

    def _cache_key(self, scored: ScoredIoC) -> str:
        return f"{scored.ioc.ioc_type.value}:{scored.ioc.value}:{round(scored.score, 1)}"

    def _build_prompt(self, scored: ScoredIoC) -> str:
        value = scored.ioc.value
        if self._config.anonymize_before_send:
            value = self._redact_value(scored.ioc.ioc_type, value)
        return (
            f"{_DEFAULT_SYSTEM_PROMPT}\n"
            f"IOC_TYPE={scored.ioc.ioc_type.value}\n"
            f"IOC_VALUE={value}\n"
            f"SCORE={scored.score:.1f}\n"
            f"TAGS={','.join(scored.ioc.tags)}\n"
        )

    def _offline_fallback(self, scored: ScoredIoC, prompt: str) -> str:
        del prompt
        summary = f"{scored.ioc.ioc_type.value} indicator reviewed locally"
        threat_context = f"Tags: {', '.join(scored.ioc.tags) or 'none'}"
        actions = "Validate against internal context before any external enrichment."
        confidence = min(1.0, max(0.1, scored.score / 100.0))
        return (
            f"SUMMARY: {summary}\n"
            f"THREAT_CONTEXT: {threat_context}\n"
            f"ACTIONS: {actions}\n"
            f"CONFIDENCE: {confidence:.2f}"
        )

    def _parse_response(self, text: str) -> EnrichmentResult:
        fields = {"summary": "", "threat_context": "", "actions": "", "confidence": "0"}
        for line in text.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()
            if key == "summary":
                fields["summary"] = value
            elif key == "threat_context":
                fields["threat_context"] = value
            elif key == "actions":
                fields["actions"] = value
            elif key == "confidence":
                fields["confidence"] = value
        try:
            confidence = float(fields["confidence"])
        except ValueError:
            confidence = 0.0
        return EnrichmentResult(
            summary=fields["summary"],
            threat_context=fields["threat_context"],
            actions=fields["actions"],
            confidence=max(0.0, min(1.0, confidence)),
        )

    def _redact_value(self, ioc_type: IoCType, value: str) -> str:
        if ioc_type == IoCType.EMAIL:
            return re.sub(r"(^.).*(@.*$)", r"\1***\2", value)
        if ioc_type in (IoCType.URL, IoCType.DOMAIN, IoCType.SUBDOMAIN):
            return re.sub(r"^[^:/]+", "***", value)
        return "***"
