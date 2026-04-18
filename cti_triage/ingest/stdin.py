"""표준입력(stdin) 기반 IoC 파서 — 한 줄에 하나씩."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from cti_triage.pipeline.protocols import BytesInput, FileInput, IngestInput, StdinInput
from cti_triage.types.error import PartialResult
from cti_triage.types.ioc import RawIoC, SourceRef


class StdinParser:
    def source_type(self) -> str:
        return "stdin"

    def parse(self, inp: IngestInput) -> PartialResult[RawIoC]:
        result: PartialResult[RawIoC] = PartialResult()
        text, source_name = _read_input(inp)

        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            result.items.append(RawIoC(
                raw_value=line,
                source=SourceRef(
                    source_type="stdin",
                    source_name=source_name,
                    retrieved_at=datetime.now(timezone.utc),
                ),
                tags=["stdin"],
            ))
        return result


def _read_input(inp: IngestInput) -> tuple[str, str]:
    if isinstance(inp, StdinInput):
        return inp.text, "stdin"
    if isinstance(inp, BytesInput):
        return inp.data.decode("utf-8-sig", errors="replace"), inp.name
    if isinstance(inp, FileInput):
        return Path(inp.path).read_text(encoding="utf-8-sig"), str(inp.path)
    return "", "unsupported"
