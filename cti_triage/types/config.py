"""설정 타입 정의 — TOML 설정 파일과 1:1 매핑."""

from __future__ import annotations

from cti_triage.types._compat import StrEnum, tomllib
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from cti_triage.types.error import ConfigError


class DedupStrategy(StrEnum):
    EXACT = "exact"
    FUZZY = "fuzzy"
    BOTH = "both"


class SourceReliability(StrEnum):
    """NATO Admiralty Code — 소스 신뢰도 (A-F)."""
    A = "A"  # Completely reliable
    B = "B"  # Usually reliable
    C = "C"  # Fairly reliable
    D = "D"  # Not usually reliable
    E = "E"  # Unreliable
    F = "F"  # Cannot judge


class InformationCredibility(StrEnum):
    """NATO Admiralty Code — 정보 신빙성 (1-6)."""
    CONFIRMED = "1"
    PROBABLY_TRUE = "2"
    POSSIBLY_TRUE = "3"
    DOUBTFUL = "4"
    IMPROBABLE = "5"
    CANNOT_JUDGE = "6"


class SeverityThresholds(BaseModel):
    critical: float = 80.0
    high: float = 60.0
    medium: float = 40.0


class ScoringConfig(BaseModel):
    multi_source_weight: float = 10.0
    recency_days: int = 30
    recency_bonus: float = 15.0
    min_confidence: float = 0.3
    severity_thresholds: SeverityThresholds = Field(default_factory=SeverityThresholds)
    tag_weights: dict[str, float] = Field(default_factory=lambda: {
        "c2": 20.0, "apt": 15.0, "ransomware": 18.0,
        "phishing": 12.0, "malware": 15.0, "dropper": 10.0,
    })


class AllowlistConfig(BaseModel):
    builtin: bool = True
    entries: list[str] = Field(default_factory=list)


class FilterConfig(BaseModel):
    max_age_days: int = 90
    allowlist: AllowlistConfig = Field(default_factory=AllowlistConfig)
    default_source_reputation: float = 0.5


class SourcesConfig(BaseModel):
    reputation: dict[str, float] = Field(default_factory=lambda: {
        "internal_siem": 1.0, "misp": 0.7, "MISP": 0.7,
        "otx": 0.5, "OTX": 0.5, "sn0int": 0.6,
        "generic_csv": 0.4, "internal": 0.8, "public_feed": 0.3,
    })


class DedupConfig(BaseModel):
    strategy: DedupStrategy = DedupStrategy.BOTH
    fuzzy_threshold: float = 0.85
    ip_subnet_mask: int = 24


class StorageConfig(BaseModel):
    enabled: bool = False
    sqlite_path: str = "cti_history.db"
    retention_days: int = 365


class ServerConfig(BaseModel):
    mode: str = "local"
    host: str = "127.0.0.1"
    port: int = 8080
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://127.0.0.1:8080", "http://localhost:8080"]
    )


class LocalImportConfig(BaseModel):
    allowed_roots: list[str] = Field(default_factory=lambda: ["."])
    max_files: int = 100
    max_file_size_mb: int = 50


class ProfileConfig(BaseModel):
    enabled: bool = False
    min_iocs_for_cluster: int = 3
    time_window_days: int = 30


class AudienceConfig(BaseModel):
    default_audience: str = "analyst"
    executive_max_items: int = 10


class LlmConfig(BaseModel):
    enabled: bool = False
    provider: str = "claude"
    model: str = "claude-sonnet-4-6"
    api_key_env: str = "ANTHROPIC_API_KEY"
    max_tokens: int = 2000
    batch_size: int = 50
    cache_ttl_hours: int = 24
    api_base_url: str | None = None
    custom_system_prompt: str | None = None
    custom_user_prompt_template: str | None = None
    anonymize_before_send: bool = True


class ApiProviderConfig(BaseModel):
    enabled: bool = False
    api_key_env: str | None = None
    base_url: str | None = None
    timeout_secs: float = 5.0
    max_queries_per_domain: int = 8
    max_results: int = 5


class ApiConfig(BaseModel):
    enabled: bool = False
    continue_on_error: bool = True
    request_timeout_secs: float = 5.0
    securitytrails: ApiProviderConfig = Field(
        default_factory=lambda: ApiProviderConfig(api_key_env="SECURITYTRAILS_API_KEY")
    )
    github: ApiProviderConfig = Field(
        default_factory=lambda: ApiProviderConfig(api_key_env="GITHUB_TOKEN")
    )


class WatchConfig(BaseModel):
    enabled: bool = False
    watch_dir: str = "./feeds"
    poll_interval_secs: int = 30
    patterns: list[str] = Field(default_factory=lambda: ["*.csv", "*.json", "*.txt"])
    auto_process: bool = True


class GeneralConfig(BaseModel):
    default_format: str = "table"
    offline_mode: bool = True


class AppConfig(BaseModel):
    general: GeneralConfig = Field(default_factory=GeneralConfig)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    filter: FilterConfig = Field(default_factory=FilterConfig)
    sources: SourcesConfig = Field(default_factory=SourcesConfig)
    dedup: DedupConfig = Field(default_factory=DedupConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    server: ServerConfig = Field(default_factory=ServerConfig)
    local_import: LocalImportConfig = Field(default_factory=LocalImportConfig)
    profile: ProfileConfig = Field(default_factory=ProfileConfig)
    audience: AudienceConfig = Field(default_factory=AudienceConfig)
    llm: LlmConfig = Field(default_factory=LlmConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)
    watch: WatchConfig = Field(default_factory=WatchConfig)

    @classmethod
    def load_from_file(cls, path: str | Path) -> "AppConfig":
        p = Path(path)
        if not p.exists():
            raise ConfigError(f"설정 파일을 찾을 수 없습니다: {p}")
        try:
            with open(p, "rb") as f:
                data = tomllib.load(f)
            return cls.model_validate(_flatten_sources(data))
        except Exception as e:
            raise ConfigError(f"설정 파일 파싱 실패: {e}") from e

    @classmethod
    def load_default(cls) -> "AppConfig":
        repo_root = Path(__file__).resolve().parents[2]
        candidates = [
            repo_root / "default.toml",
            repo_root / "config" / "default.toml",
        ]
        for default_path in candidates:
            if default_path.exists():
                return cls.load_from_file(default_path)
        return cls()


def _flatten_sources(data: dict[str, Any]) -> dict[str, Any]:
    """TOML의 [sources.reputation]을 Pydantic 구조에 맞춤."""
    if "sources" in data and "reputation" in data["sources"]:
        data["sources"] = {"reputation": data["sources"]["reputation"]}
    return data
