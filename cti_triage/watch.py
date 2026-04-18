"""디렉토리 감시.
파일 modification time 기반 폴링, 패턴 매칭, 자동 파이프라인 실행."""

from __future__ import annotations

import asyncio
import fnmatch
import logging
from dataclasses import dataclass
from pathlib import Path

from cti_triage.types.config import AppConfig
from cti_triage.pipeline.engine import Pipeline
from cti_triage.pipeline.protocols import FileInput
from cti_triage.output.json_out import JsonRenderer

logger = logging.getLogger(__name__)


@dataclass
class WatchResult:
    file: Path
    success: bool
    result_count: int = 0
    output_json: str | None = None
    error: str | None = None


class DirectoryWatcher:
    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self._seen: dict[Path, float] = {}

    @property
    def seen_count(self) -> int:
        return len(self._seen)

    def scan_new_files(self) -> list[Path]:
        watch_dir = Path(self.config.watch.watch_dir)
        if not watch_dir.is_dir():
            logger.warning("감시 디렉토리 없음: %s", watch_dir)
            return []

        new_files: list[Path] = []
        patterns = self.config.watch.patterns

        for entry in watch_dir.iterdir():
            if not entry.is_file():
                continue
            if not _matches_patterns(entry.name, patterns):
                continue
            mtime = entry.stat().st_mtime
            prev = self._seen.get(entry)
            if prev is not None and prev >= mtime:
                continue
            self._seen[entry] = mtime
            new_files.append(entry)

        return new_files

    def process_files(self, files: list[Path]) -> list[WatchResult]:
        results: list[WatchResult] = []
        renderer = JsonRenderer()

        for f in files:
            try:
                pipeline = Pipeline(self.config)
                output = pipeline.run([(FileInput(path=f), None)])
                rendered = renderer.render(output)
                results.append(WatchResult(
                    file=f,
                    success=True,
                    result_count=len(output.scored),
                    output_json=rendered,
                ))
                logger.info("처리 완료: %s (%d IoCs)", f.name, len(output.scored))
            except Exception as e:
                results.append(WatchResult(file=f, success=False, error=str(e)))
                logger.error("처리 실패: %s — %s", f.name, e)

        return results

    def poll_once(self) -> list[WatchResult]:
        new_files = self.scan_new_files()
        if not new_files:
            return []
        if self.config.watch.auto_process:
            return self.process_files(new_files)
        return [WatchResult(file=f, success=True) for f in new_files]

    async def run_loop(self) -> None:
        interval = self.config.watch.poll_interval_secs
        watch_dir = self.config.watch.watch_dir
        logger.info(
            "감시 시작: dir=%s, interval=%ds, patterns=%s",
            watch_dir, interval, self.config.watch.patterns,
        )
        while True:
            results = self.poll_once()
            for r in results:
                if r.success:
                    logger.info("[watch] %s: %d IoCs", r.file.name, r.result_count)
                else:
                    logger.error("[watch] %s: %s", r.file.name, r.error)
            await asyncio.sleep(interval)


def _matches_patterns(filename: str, patterns: list[str]) -> bool:
    if not patterns:
        return True
    return any(fnmatch.fnmatch(filename.lower(), p.lower()) for p in patterns)
