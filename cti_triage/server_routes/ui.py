"""UI and health routes."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response

from cti_triage.server_ui import dashboard_html


def register_ui_routes(app: FastAPI) -> None:
    @app.get("/", response_class=HTMLResponse)
    async def dashboard():
        return HTMLResponse(dashboard_html(), headers={"Cache-Control": "no-store, max-age=0"})

    @app.get("/favicon.ico")
    async def favicon():
        return Response(status_code=204)

    @app.get("/health")
    async def health():
        return {"status": "ok", "version": "0.1.0", "service": "cti-triage"}
