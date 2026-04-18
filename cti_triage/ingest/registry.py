"""IngestRegistry — 파서 선택 및 배치 수집."""

from __future__ import annotations

from pathlib import Path

from cti_triage.ingest.csv_parser import CsvParser
from cti_triage.ingest.generic_json import GenericJsonParser
from cti_triage.ingest.misp import MispParser
from cti_triage.ingest.otx import OtxParser
from cti_triage.ingest.sn0int import Sn0intParser
from cti_triage.ingest.stdin import StdinParser
from cti_triage.ingest.stix import StixParser
from cti_triage.pipeline.protocols import BytesInput, FileInput, IngestInput, IngestSource, StdinInput
from cti_triage.types.error import ItemError, PartialResult, UnsupportedFormatError
from cti_triage.types.ioc import RawIoC

MAX_IOCS_PER_BATCH = 100_000

_EXT_MAP: dict[str, str] = {
    ".csv": "csv",
    ".json": "json",
    ".txt": "stdin",
}

_HINT_MAP: dict[str, str] = {
    "csv": "csv",
    "json": "json",
    "stdin": "stdin",
    "stix": "stix",
    "misp": "misp",
    "sn0int": "sn0int",
    "otx": "otx",
}


class IngestRegistry:
    def __init__(self) -> None:
        self._parsers: list[IngestSource] = [
            CsvParser(),
            GenericJsonParser(),
            StdinParser(),
            StixParser(),
            MispParser(),
            Sn0intParser(),
            OtxParser(),
        ]
        self._by_type: dict[str, IngestSource] = {
            p.source_type(): p for p in self._parsers
        }

    def select_parser(self, inp: IngestInput, hint: str | None = None) -> IngestSource | None:
        # 1. 명시적 힌트
        if hint and hint in _HINT_MAP:
            return self._by_type.get(_HINT_MAP[hint])

        # 2. 파일 확장자
        if isinstance(inp, FileInput):
            ext = Path(inp.path).suffix.lower()
            if ext in _EXT_MAP:
                return self._by_type.get(_EXT_MAP[ext])

        if isinstance(inp, BytesInput):
            ext = Path(inp.name).suffix.lower()
            if ext in _EXT_MAP:
                return self._by_type.get(_EXT_MAP[ext])

        # 3. stdin
        if isinstance(inp, StdinInput):
            return self._by_type.get("stdin")

        # 4. 기본: json
        return self._by_type.get("json")

    def ingest_all(
        self, inputs: list[tuple[IngestInput, str | None]],
    ) -> PartialResult[RawIoC]:
        result: PartialResult[RawIoC] = PartialResult()

        for inp, hint in inputs:
            parser = self.select_parser(inp, hint)
            if parser is None:
                result.errors.append(ItemError(
                    input_hint=str(inp),
                    error=UnsupportedFormatError(hint or "unknown"),
                ))
                continue

            partial = parser.parse(inp)
            result.items.extend(partial.items)
            result.errors.extend(partial.errors)

        # 배치 크기 제한
        if len(result.items) > MAX_IOCS_PER_BATCH:
            result.items = result.items[:MAX_IOCS_PER_BATCH]

        return result
