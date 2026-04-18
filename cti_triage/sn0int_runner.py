"""sn0int CLI 래퍼.
sn0int 바이너리를 서브프로세스로 실행하여 결과를 파이프라인에 주입."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

from cti_triage.types.error import ItemError, PartialResult, TriageError
from cti_triage.types.ioc import RawIoC
from cti_triage.ingest.sn0int import Sn0intParser
from cti_triage.pipeline.protocols import StdinInput


@dataclass
class Sn0intOutput:
    stdout: str
    stderr: str
    exit_code: int | None


class Sn0intRunner:
    def __init__(
        self,
        binary: str = "sn0int",
        workspace: Path | None = None,
        timeout: int = 120,
    ) -> None:
        self.binary = binary
        self.workspace = workspace
        self.timeout = timeout

    def is_available(self) -> bool:
        try:
            r = subprocess.run(
                [self.binary, "--version"],
                capture_output=True, timeout=10,
            )
            return r.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    def version(self) -> str:
        output = self._exec(["--version"])
        return output.stdout.strip()

    def select(self, entity_type: str) -> Sn0intOutput:
        return self._exec(["select", entity_type, "--json"])

    def run_module(self, module: str, target: str | None = None) -> Sn0intOutput:
        args = ["run", "-m", module]
        if target:
            args.extend(["-o", target])
        return self._exec(args)

    def export(self) -> Sn0intOutput:
        return self._exec(["export", "--json"])

    def select_and_parse(self, entity_type: str) -> PartialResult[RawIoC]:
        try:
            output = self.select(entity_type)
        except TriageError as e:
            result: PartialResult[RawIoC] = PartialResult()
            result.errors.append(ItemError(f"sn0int select {entity_type}", e))
            return result

        if output.exit_code != 0:
            result = PartialResult()
            result.errors.append(ItemError(
                f"sn0int select {entity_type}",
                TriageError(f"exit code: {output.exit_code}, stderr: {output.stderr.strip()}"),
            ))
            return result

        parser = Sn0intParser()
        return parser.parse(StdinInput(text=output.stdout))

    def run_module_and_parse(
        self, module: str, target: str | None = None,
    ) -> PartialResult[RawIoC]:
        try:
            output = self.run_module(module, target)
        except TriageError as e:
            result: PartialResult[RawIoC] = PartialResult()
            result.errors.append(ItemError(f"sn0int run -m {module}", e))
            return result

        if output.exit_code != 0 and not output.stdout.strip():
            result = PartialResult()
            result.errors.append(ItemError(
                f"sn0int run -m {module}",
                TriageError(f"실행 실패 (exit {output.exit_code}): {output.stderr.strip()}"),
            ))
            return result

        parser = Sn0intParser()
        return parser.parse(StdinInput(text=output.stdout))

    def export_and_parse(self) -> PartialResult[RawIoC]:
        try:
            output = self.export()
        except TriageError as e:
            result: PartialResult[RawIoC] = PartialResult()
            result.errors.append(ItemError("sn0int export", e))
            return result

        parser = Sn0intParser()
        return parser.parse(StdinInput(text=output.stdout))

    def select_all_types(self) -> PartialResult[RawIoC]:
        combined: PartialResult[RawIoC] = PartialResult()
        for entity in ("domains", "subdomains", "ipaddrs", "urls", "emails"):
            partial = self.select_and_parse(entity)
            combined.items.extend(partial.items)
            combined.errors.extend(partial.errors)
        return combined

    def _exec(self, args: list[str]) -> Sn0intOutput:
        cmd = [self.binary] + args
        if self.workspace:
            cmd.extend(["--workspace", str(self.workspace)])

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                timeout=self.timeout,
                stdin=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            raise TriageError(
                f"sn0int 바이너리를 찾을 수 없습니다 ({self.binary}). "
                "sn0int가 설치되어 있는지 확인하세요."
            )
        except subprocess.TimeoutExpired:
            raise TriageError(f"sn0int 실행 타임아웃 ({self.timeout}초)")

        return Sn0intOutput(
            stdout=result.stdout.decode("utf-8", errors="replace"),
            stderr=result.stderr.decode("utf-8", errors="replace"),
            exit_code=result.returncode,
        )


def jsonlines_to_array(text: str) -> str:
    """JSON Lines -> JSON 배열 변환."""
    lines = [
        line.strip() for line in text.splitlines()
        if line.strip() and (line.strip().startswith("{") or line.strip().startswith("["))
    ]
    if len(lines) == 1:
        return lines[0]
    return "[" + ",".join(lines) + "]"
