"""에러 타입 및 PartialResult 패턴."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Generic, TypeVar

T = TypeVar("T")


class TriageError(Exception):
    """CTI Triage 기본 예외."""


class FileReadError(TriageError):
    def __init__(self, path: str, source: Exception | None = None):
        self.path = path
        self.source = source
        super().__init__(f"파일 읽기 실패: {path}: {source}")


class CsvParseError(TriageError):
    def __init__(self, row: int, detail: str):
        self.row = row
        self.detail = detail
        super().__init__(f"CSV 파싱 오류 (행 {row}): {detail}")


class JsonParseError(TriageError):
    def __init__(self, detail: str):
        self.detail = detail
        super().__init__(f"JSON 파싱 오류: {detail}")


class UnsupportedFormatError(TriageError):
    def __init__(self, fmt: str):
        self.format = fmt
        super().__init__(f"지원하지 않는 형식: {fmt}")


class UnrecognizedIoCError(TriageError):
    def __init__(self, value: str):
        self.value = value
        super().__init__(f"IoC 타입 인식 실패: {value}")


class ConfigError(TriageError):
    def __init__(self, detail: str):
        self.detail = detail
        super().__init__(f"설정 오류: {detail}")


class LlmApiError(TriageError):
    def __init__(self, detail: str):
        self.detail = detail
        super().__init__(f"LLM API 오류: {detail}")


@dataclass
class ItemError:
    """개별 항목 처리 실패 기록."""
    input_hint: str
    error: TriageError


@dataclass
class PartialResult(Generic[T]):
    """부분 성공 패턴 — 성공 항목과 에러를 동시에 보관."""
    items: list[T] = field(default_factory=list)
    errors: list[ItemError] = field(default_factory=list)

    def has_errors(self) -> bool:
        return len(self.errors) > 0

    @property
    def success_count(self) -> int:
        return len(self.items)

    @property
    def error_count(self) -> int:
        return len(self.errors)
