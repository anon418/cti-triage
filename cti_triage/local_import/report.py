"""Build local export import summaries without network collection."""

from __future__ import annotations

import json
from pathlib import Path

from cti_triage.pipeline.engine import Pipeline
from cti_triage.pipeline.protocols import FileInput
from cti_triage.types.config import AppConfig
from cti_triage.types.local_import import LocalImportFileSummary, LocalImportReport, display_path


SUPPORTED_EXTENSIONS: dict[str, str] = {
    ".csv": "csv",
    ".json": "json",
    ".txt": "stdin",
    ".stix": "stix",
}


def build_local_import_report(
    root: Path,
    config: AppConfig,
    target: str | None = None,
    recursive: bool = False,
    max_files: int = 100,
    max_file_size_bytes: int | None = None,
) -> LocalImportReport:
    """Summarize local export files and run local triage per supported file."""
    root = root.resolve()
    if not root.exists():
        raise FileNotFoundError(f"local import path not found: {root}")
    if root.is_file():
        candidates = [root]
        base = root.parent
    else:
        iterator = root.rglob("*") if recursive else root.iterdir()
        candidates = sorted(path for path in iterator if path.is_file())
        base = root

    target_filter = target.strip().lower() if target else None
    report = LocalImportReport(root=str(root), target=target_filter, recursive=recursive)
    pipeline = Pipeline(config)

    for path in candidates:
        if len(report.files) >= max_files:
            report.unsupported_paths.append(f"max_files limit reached at {max_files}")
            break
        if target_filter and target_filter not in path.name.lower():
            continue
        hint = SUPPORTED_EXTENSIONS.get(path.suffix.lower())
        if hint is None:
            report.unsupported_files += 1
            report.unsupported_paths.append(display_path(path, base))
            continue
        if max_file_size_bytes is not None and path.stat().st_size > max_file_size_bytes:
            report.unsupported_files += 1
            report.unsupported_paths.append(f"{display_path(path, base)} (too large)")
            continue

        file_summary = _triage_file(path, base, hint, pipeline)
        report.files.append(file_summary)
        report.supported_files += 1
        report.total_scored += file_summary.scored_count
        report.total_noise += file_summary.noise_count
        report.total_errors += file_summary.error_count

    report.next_steps = _next_steps(report)
    return report


def _triage_file(path: Path, base: Path, hint: str, pipeline: Pipeline) -> LocalImportFileSummary:
    if hint == "json":
        special = _summarize_non_ioc_json(path, base)
        if special is not None:
            return special
    try:
        output = pipeline.run([(FileInput(path=path), hint)])
        top = max(output.scored, key=lambda item: item.score, default=None)
        return LocalImportFileSummary(
            path=display_path(path, base),
            parser_hint=hint,
            status=_status_for_output(output),
            scored_count=len(output.scored),
            noise_count=len(output.noise),
            error_count=output.stats.parse_errors + output.stats.normalize_errors,
            top_score=round(top.score, 1) if top else None,
            top_value=top.ioc.value if top else None,
        )
    except Exception as exc:
        return LocalImportFileSummary(
            path=display_path(path, base),
            parser_hint=hint,
            status="error",
            error_count=1,
            error_messages=[str(exc)],
        )


def _summarize_non_ioc_json(path: Path, base: Path) -> LocalImportFileSummary | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None
    if isinstance(data, dict) and isinstance(data.get("evidence"), list):
        return LocalImportFileSummary(
            path=display_path(path, base),
            parser_hint="exposure",
            status="exposure_evidence",
            scored_count=0,
            noise_count=0,
            error_count=0,
            error_messages=[
                f"{len(data.get('evidence', []))} exposure evidence record(s); use exposure analysis for reporting."
            ],
        )
    seed_keys = {"domain", "ip", "email", "org_name", "brand_name"}
    if isinstance(data, dict) and seed_keys.intersection(data):
        return LocalImportFileSummary(
            path=display_path(path, base),
            parser_hint="baseline",
            status="baseline_seed",
            scored_count=0,
            noise_count=0,
            error_count=0,
            error_messages=["Seed baseline request; use baseline report for collection gaps."],
        )
    return None


def _next_steps(report: LocalImportReport) -> list[str]:
    steps = []
    if report.supported_files == 0:
        steps.append("Add supported local exports: CSV, JSON, TXT, or STIX.")
    if report.total_errors > 0:
        steps.append("Review file-level parse errors before using this import for reporting.")
    if report.total_scored > 0:
        steps.append("Use the scored IoCs as input to exposure analysis or recurring history/diff workflows.")
    if report.unsupported_files > 0:
        steps.append("Convert unsupported files to CSV, JSON, TXT, or STIX before import.")
    if not steps:
        steps.append("No actionable local import results were found. Add evidence exports or run a seed baseline.")
    return steps


def _status_for_output(output) -> str:
    if output.scored:
        return "ok"
    if output.noise:
        return "noise_only"
    if output.stats.parse_errors or output.stats.normalize_errors:
        return "partial"
    return "empty"
