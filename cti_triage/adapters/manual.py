"""사용자 seed를 그대로 파이프라인에 넣는 로컬 collector."""

from __future__ import annotations

from cti_triage.adapters.base import CollectedInput, CollectionRequest, CollectionResult
from cti_triage.pipeline.protocols import StdinInput


class ManualSeedCollector:
    def name(self) -> str:
        return "manual"

    def is_available(self) -> bool:
        return True

    def collect(self, request: CollectionRequest) -> CollectionResult:
        return CollectionResult(items=[
            CollectedInput(
                source_name="manual",
                ingest_input=StdinInput(text=request.target),
                parser_hint="stdin",
                metadata={"target_type": request.target_type},
            )
        ])

