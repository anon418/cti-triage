"""FastAPI application assembly for CTI Triage."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from cti_triage.server_routes.config import register_config_routes
from cti_triage.server_routes.exposure import register_exposure_routes
from cti_triage.server_routes.triage import register_triage_routes
from cti_triage.server_routes.ui import register_ui_routes
from cti_triage.server_ui import static_dir
from cti_triage.types.config import AppConfig


def create_app(config: AppConfig | None = None) -> FastAPI:
    if config is None:
        config = AppConfig.load_default()

    app = FastAPI(title="CTI Triage Server", version="0.1.0")
    app.mount("/static", StaticFiles(directory=static_dir()), name="static")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.server.cors_origins,
        allow_methods=["GET", "POST", "OPTIONS", "DELETE"],
        allow_headers=["Content-Type", "Accept"],
    )

    register_ui_routes(app)
    register_config_routes(app, config)
    register_triage_routes(app, config)
    register_exposure_routes(app, config)
    return app
