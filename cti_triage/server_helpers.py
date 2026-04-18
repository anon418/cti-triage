"""Shared helpers for FastAPI route modules."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import HTTPException, UploadFile
from fastapi.responses import JSONResponse

from cti_triage.output.exposure_markdown import ExposureMarkdownRenderer
from cti_triage.storage.exposure_history import ExposureHistory
from cti_triage.types.config import AppConfig
from cti_triage.types.exposure import ExposureReport

MAX_BODY_SIZE = 10 * 1024 * 1024
MAX_UPLOAD_SIZE = 50 * 1024 * 1024


def feature_flags(config: AppConfig) -> dict[str, bool]:
    return {
        "storage_enabled": config.storage.enabled,
        "profile_enabled": config.profile.enabled,
        "llm_enabled": config.llm.enabled,
        "watch_enabled": config.watch.enabled,
    }


def local_import_root(root: str, config: AppConfig) -> Path:
    requested = Path(root).expanduser().resolve()
    allowed_roots = config.local_import.allowed_roots or ["."]
    for allowed in allowed_roots:
        allowed_path = Path(allowed).expanduser().resolve()
        try:
            requested.relative_to(allowed_path)
            return requested
        except ValueError:
            continue
    raise HTTPException(403, "local import root is outside allowed_roots")


def render_exposure_response(
    report: ExposureReport,
    format: str,
    history_id: str | None = None,
) -> JSONResponse:
    if format in ("markdown", "md"):
        return JSONResponse({
            "target_domain": report.target_domain,
            "markdown": ExposureMarkdownRenderer().render(report),
            "stats": report.stats.model_dump(mode="json"),
            "history_id": history_id,
        })
    if format != "json":
        raise HTTPException(400, f"지원하지 않는 exposure 출력 형식: {format}")
    payload = report.model_dump(mode="json")
    if history_id:
        payload["history_id"] = history_id
    return JSONResponse(payload)


async def read_upload(file: UploadFile) -> bytes:
    data = await file.read()
    if len(data) > MAX_UPLOAD_SIZE:
        raise HTTPException(413, f"파일 {file.filename}이 50MB를 초과합니다")
    return data


def save_exposure_report(config: AppConfig, report: ExposureReport) -> str:
    history = ExposureHistory(config.storage.sqlite_path)
    try:
        history.cleanup_old(config.storage.retention_days)
        return history.save(report)
    finally:
        history.close()


def response_json_payload(response: JSONResponse) -> dict:
    return json.loads(response.body.decode("utf-8"))


def retention_cutoff_iso(retention_days: int) -> str:
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(retention_days, 0))
    return cutoff.isoformat()
