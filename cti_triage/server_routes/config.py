"""Configuration and stats routes."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cti_triage.server_helpers import feature_flags
from cti_triage.types.config import AppConfig


class FeatureToggleUpdate(BaseModel):
    storage_enabled: bool | None = None
    profile_enabled: bool | None = None
    llm_enabled: bool | None = None
    watch_enabled: bool | None = None


def register_config_routes(app: FastAPI, config: AppConfig) -> None:
    @app.get("/api/config")
    async def get_config():
        sc = config.scoring
        return {
            "scoring": {
                "multi_source_weight": sc.multi_source_weight,
                "recency_days": sc.recency_days,
                "recency_bonus": sc.recency_bonus,
                "min_confidence": sc.min_confidence,
                "severity_thresholds": sc.severity_thresholds.model_dump(),
                "tag_weights": sc.tag_weights,
            },
            "filter": {
                "max_age_days": config.filter.max_age_days,
                "allowlist_builtin": config.filter.allowlist.builtin,
            },
            "features": feature_flags(config),
            "server": {
                "mode": config.server.mode,
                "cors_origins": config.server.cors_origins,
            },
            "local_import": {
                "allowed_roots": config.local_import.allowed_roots,
                "max_files": config.local_import.max_files,
                "max_file_size_mb": config.local_import.max_file_size_mb,
            },
        }

    @app.post("/api/config/features")
    async def update_features(payload: FeatureToggleUpdate):
        updates = payload.model_dump(exclude_none=True)
        if not updates:
            raise HTTPException(400, "업데이트할 기능이 없습니다")

        if "storage_enabled" in updates:
            config.storage.enabled = updates["storage_enabled"]
        if "profile_enabled" in updates:
            config.profile.enabled = updates["profile_enabled"]
        if "llm_enabled" in updates:
            config.llm.enabled = updates["llm_enabled"]
        if "watch_enabled" in updates:
            config.watch.enabled = updates["watch_enabled"]

        return {
            "message": "기능 설정이 업데이트되었습니다",
            "features": feature_flags(config),
            "watch_note": "watch는 서버 토글만 바뀌며, 실제 감시는 watch 명령 실행 시 동작합니다.",
        }

    @app.get("/api/stats")
    async def get_stats():
        if not config.storage.enabled:
            return {
                "enabled": False,
                "message": "히스토리 저장소가 비활성화 상태입니다 (storage.enabled=false)",
            }
        from cti_triage.storage.sqlite import SqliteHistory

        history = SqliteHistory(config.storage)
        try:
            return {
                "enabled": True,
                "total_iocs_stored": history.total_count(),
                "severity_distribution": history.severity_distribution(),
                "type_distribution": history.type_distribution(),
                "recent_high_severity": [vars(r) for r in history.recent_high_severity(10)],
                "storage_path": config.storage.sqlite_path,
                "retention_days": config.storage.retention_days,
            }
        finally:
            history.close()
