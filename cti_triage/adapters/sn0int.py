"""sn0int wrapper를 adapter 계층으로 노출."""

from __future__ import annotations

import json

from cti_triage.adapters.base import (
    CollectedInput,
    CollectionError,
    CollectionRequest,
    CollectionResult,
)
from cti_triage.pipeline.protocols import StdinInput
from cti_triage.sn0int_runner import Sn0intRunner


class Sn0intCollector:
    def __init__(self, runner: Sn0intRunner | None = None) -> None:
        self.runner = runner or Sn0intRunner()

    def name(self) -> str:
        return "sn0int"

    def is_available(self) -> bool:
        return self.runner.is_available()

    def collect(self, request: CollectionRequest) -> CollectionResult:
        result = CollectionResult()
        if not self.is_available():
            result.errors.append(CollectionError(
                adapter=self.name(),
                message="sn0int 바이너리를 찾을 수 없습니다",
            ))
            return result

        raw = self.runner.select_all_types()
        if raw.errors:
            result.errors.extend(
                CollectionError(adapter=self.name(), message=str(err.error))
                for err in raw.errors
            )

        if not raw.items:
            return result

        payload = json.dumps([
            {
                "value": item.raw_value,
                "type": item.suggested_type.name if item.suggested_type else "",
                "source": item.source.source_type,
                "tags": item.tags,
            }
            for item in raw.items
        ])
        result.items.append(CollectedInput(
            source_name="sn0int",
            ingest_input=StdinInput(text=payload),
            parser_hint="json",
            metadata={"target": request.target, "target_type": request.target_type},
        ))
        return result

