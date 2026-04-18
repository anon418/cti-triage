"""Baseline, local import, and IoC triage routes."""

from __future__ import annotations

import json

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse

from cti_triage.baseline.report import build_seed_baseline_report
from cti_triage.local_import.report import build_local_import_report
from cti_triage.output.baseline_markdown import BaselineMarkdownRenderer
from cti_triage.output.json_out import JsonRenderer
from cti_triage.output.local_import_markdown import LocalImportMarkdownRenderer
from cti_triage.pipeline.engine import Pipeline
from cti_triage.pipeline.protocols import BytesInput, StdinInput
from cti_triage.server_helpers import MAX_BODY_SIZE, MAX_UPLOAD_SIZE, local_import_root
from cti_triage.server_ui import detect_hint, make_renderer
from cti_triage.types.baseline import SeedBaselineRequest
from cti_triage.types.config import AppConfig


def register_triage_routes(app: FastAPI, config: AppConfig) -> None:
    @app.post("/api/triage")
    @app.post("/triage")
    async def triage_text(
        request: Request,
        format: str = Query("json"),
    ):
        body = await request.body()
        if len(body) > MAX_BODY_SIZE:
            raise HTTPException(413, "Body가 10MB를 초과합니다")
        text = body.decode("utf-8", errors="replace").strip()
        if not text:
            raise HTTPException(400, "입력이 비어있습니다")

        hint = detect_hint(text)
        pipeline = Pipeline(config)
        try:
            output = pipeline.run([(StdinInput(text=text), hint)])
        except Exception as e:
            raise HTTPException(422, f"파이프라인 오류: {e}")

        renderer = make_renderer(format)
        rendered = renderer.render(output)

        try:
            return JSONResponse(json.loads(rendered))
        except json.JSONDecodeError:
            return JSONResponse({"raw": rendered})

    @app.post("/api/triage/upload")
    async def triage_upload(
        files: list[UploadFile] = File(...),
        format: str = Query("json"),
    ):
        if not files:
            raise HTTPException(400, "파일이 없습니다")

        inputs = []
        uploaded_names: list[str] = []
        uploaded_bytes = 0
        for f in files:
            data = await f.read()
            if len(data) > MAX_UPLOAD_SIZE:
                raise HTTPException(413, f"파일 {f.filename}이 50MB를 초과합니다")
            if not data:
                continue
            uploaded_names.append(f.filename or "upload")
            uploaded_bytes += len(data)
            inputs.append((BytesInput(data=data, name=f.filename or "upload"), None))

        if not inputs:
            raise HTTPException(400, "유효한 파일이 없습니다")

        pipeline = Pipeline(config)
        try:
            output = pipeline.run(inputs)
        except Exception as e:
            raise HTTPException(422, f"파이프라인 오류: {e}")

        rendered = JsonRenderer().render(output)
        payload = json.loads(rendered)
        payload["upload"] = {
            "file_count": len(uploaded_names),
            "filenames": uploaded_names,
            "total_bytes": uploaded_bytes,
        }
        return JSONResponse(payload)

    @app.post("/api/baseline")
    async def baseline_report(
        payload: SeedBaselineRequest,
        format: str = Query("json"),
    ):
        report = build_seed_baseline_report(payload)
        if format == "json":
            return JSONResponse(report.model_dump(mode="json"))
        if format in ("markdown", "md"):
            return JSONResponse({
                "report_type": report.report_type,
                "assertion_level": report.assertion_level,
                "markdown": BaselineMarkdownRenderer().render(report),
            })
        raise HTTPException(400, f"지원하지 않는 baseline 출력 형식: {format}")

    @app.post("/api/import/local")
    async def local_import_report(
        root: str = Form(...),
        target: str | None = Form(None),
        recursive: bool = Form(False),
        max_files: int = Form(100),
        format: str = Query("json"),
    ):
        try:
            safe_root = local_import_root(root, config)
            report = build_local_import_report(
                root=safe_root,
                config=config,
                target=target,
                recursive=recursive,
                max_files=max(1, min(max_files, config.local_import.max_files)),
                max_file_size_bytes=config.local_import.max_file_size_mb * 1024 * 1024,
            )
        except FileNotFoundError as e:
            raise HTTPException(404, str(e))
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(422, f"local import 오류: {e}")
        if format == "json":
            return JSONResponse(report.model_dump(mode="json"))
        if format in ("markdown", "md"):
            return JSONResponse({
                "markdown": LocalImportMarkdownRenderer().render(report),
                "summary": report.model_dump(mode="json"),
            })
        raise HTTPException(400, f"지원하지 않는 import 출력 형식: {format}")
