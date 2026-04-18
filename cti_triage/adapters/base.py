"""수집 adapter 프로토콜과 공통 타입."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from cti_triage.pipeline.protocols import IngestInput


@dataclass
class CollectionRequest:
    target: str
    target_type: str = "domain"


@dataclass
class CollectedInput:
    source_name: str
    ingest_input: IngestInput
    parser_hint: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass
class CollectionError:
    adapter: str
    message: str


@dataclass
class CollectionResult:
    items: list[CollectedInput] = field(default_factory=list)
    errors: list[CollectionError] = field(default_factory=list)


@runtime_checkable
class Collector(Protocol):
    def name(self) -> str: ...
    def is_available(self) -> bool: ...
    def collect(self, request: CollectionRequest) -> CollectionResult: ...

