"""로컬 디렉토리의 CTI/OSINT 피드를 수집하는 collector."""

from __future__ import annotations

from pathlib import Path

from cti_triage.adapters.base import (
    CollectedInput,
    CollectionError,
    CollectionRequest,
    CollectionResult,
)
from cti_triage.pipeline.protocols import FileInput

_PARSER_HINTS = {
    ".csv": "csv",
    ".json": "json",
    ".txt": "stdin",
    ".stix": "stix",
}


class DirectoryFeedCollector:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def name(self) -> str:
        return "directory"

    def is_available(self) -> bool:
        return self.root.is_dir()

    def collect(self, request: CollectionRequest) -> CollectionResult:
        result = CollectionResult()
        if not self.root.is_dir():
            result.errors.append(CollectionError(
                adapter=self.name(),
                message=f"디렉토리를 찾을 수 없습니다: {self.root}",
            ))
            return result

        target = request.target.strip().lower()
        for path in sorted(self.root.iterdir()):
            if not path.is_file():
                continue
            parser_hint = _PARSER_HINTS.get(path.suffix.lower())
            if parser_hint is None:
                continue
            if target and target not in path.name.lower():
                continue
            result.items.append(CollectedInput(
                source_name="directory",
                ingest_input=FileInput(path=path),
                parser_hint=parser_hint,
                metadata={"path": str(path)},
            ))
        return result

