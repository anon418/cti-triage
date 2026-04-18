"""Local export import report models."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, Field


class LocalImportFileSummary(BaseModel):
    path: str
    parser_hint: str
    status: str
    scored_count: int = 0
    noise_count: int = 0
    error_count: int = 0
    top_score: float | None = None
    top_value: str | None = None
    error_messages: list[str] = Field(default_factory=list)


class LocalImportReport(BaseModel):
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    root: str
    target: str | None = None
    recursive: bool = False
    supported_files: int = 0
    unsupported_files: int = 0
    total_scored: int = 0
    total_noise: int = 0
    total_errors: int = 0
    files: list[LocalImportFileSummary] = Field(default_factory=list)
    unsupported_paths: list[str] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)


def display_path(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)
