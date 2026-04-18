"""Exposure reporting and history routes."""

from __future__ import annotations

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse

from cti_triage.exposure.diff import diff_exposure_reports
from cti_triage.exposure.ioc_bridge import evidence_from_pipeline_output
from cti_triage.exposure.parser import parse_exposure_text
from cti_triage.exposure.report import build_exposure_report
from cti_triage.pipeline.engine import Pipeline
from cti_triage.pipeline.protocols import BytesInput
from cti_triage.server_helpers import (
    MAX_BODY_SIZE,
    read_upload,
    render_exposure_response,
    response_json_payload,
    save_exposure_report,
)
from cti_triage.storage.exposure_history import ExposureHistory
from cti_triage.types.config import AppConfig


def register_exposure_routes(app: FastAPI, config: AppConfig) -> None:
    @app.post("/api/exposure")
    async def exposure_text(
        request: Request,
        target: str = Query(...),
        format: str = Query("json"),
        save: bool = Query(False),
    ):
        body = await request.body()
        if len(body) > MAX_BODY_SIZE:
            raise HTTPException(413, "Body가 10MB를 초과합니다")
        text = body.decode("utf-8", errors="replace").strip()
        if not text:
            raise HTTPException(400, "입력이 비어있습니다")

        try:
            evidence = parse_exposure_text(text, target)
            report = build_exposure_report(target, evidence)
        except Exception as e:
            raise HTTPException(422, f"exposure 보고서 생성 오류: {e}")

        history_id = save_exposure_report(config, report) if save else None
        return render_exposure_response(report, format, history_id)

    @app.post("/api/exposure/upload")
    async def exposure_upload(
        target: str = Form(...),
        files: list[UploadFile] = File(...),
        format: str = Query("json"),
        save: bool = Query(False),
    ):
        if not files:
            raise HTTPException(400, "파일이 없습니다")

        evidence = []
        uploaded_names: list[str] = []
        uploaded_bytes = 0
        for f in files:
            data = await read_upload(f)
            if not data:
                continue
            name = f.filename or "upload"
            uploaded_names.append(name)
            uploaded_bytes += len(data)
            try:
                evidence.extend(parse_exposure_text(data.decode("utf-8-sig", errors="replace"), target, source_name=name))
            except Exception as e:
                raise HTTPException(422, f"파일 {name} 파싱 오류: {e}")

        if not evidence:
            raise HTTPException(400, "유효한 exposure evidence가 없습니다")

        report = build_exposure_report(target, evidence)
        response = render_exposure_response(report, format, save_exposure_report(config, report) if save else None)
        payload = response_json_payload(response)
        payload["upload"] = {
            "file_count": len(uploaded_names),
            "filenames": uploaded_names,
            "total_bytes": uploaded_bytes,
        }
        return JSONResponse(payload)

    @app.post("/api/exposure/analyze")
    async def exposure_analyze_upload(
        target: str = Form(...),
        evidence_text: str | None = Form(None),
        evidence_files: list[UploadFile] | None = File(None),
        ioc_files: list[UploadFile] | None = File(None),
        ioc_parser: str | None = Form(None),
        min_ioc_score: float = Form(40.0),
        format: str = Query("json"),
        save: bool = Query(False),
    ):
        evidence = []
        upload_meta = {
            "evidence_files": [],
            "ioc_files": [],
            "total_bytes": 0,
        }

        if evidence_text and evidence_text.strip():
            try:
                evidence.extend(parse_exposure_text(evidence_text.strip(), target, source_name="form_text"))
            except Exception as e:
                raise HTTPException(422, f"입력 텍스트 파싱 오류: {e}")

        for f in evidence_files or []:
            data = await read_upload(f)
            if not data:
                continue
            name = f.filename or "evidence"
            upload_meta["evidence_files"].append(name)
            upload_meta["total_bytes"] += len(data)
            try:
                evidence.extend(parse_exposure_text(
                    data.decode("utf-8-sig", errors="replace"),
                    target,
                    source_name=name,
                ))
            except Exception as e:
                raise HTTPException(422, f"증거 파일 {name} 파싱 오류: {e}")

        ioc_inputs = []
        for f in ioc_files or []:
            data = await read_upload(f)
            if not data:
                continue
            name = f.filename or "ioc"
            upload_meta["ioc_files"].append(name)
            upload_meta["total_bytes"] += len(data)
            ioc_inputs.append((BytesInput(data=data, name=name), ioc_parser))

        if ioc_inputs:
            try:
                output = Pipeline(config).run(ioc_inputs)
                evidence.extend(evidence_from_pipeline_output(target, output, min_ioc_score))
            except Exception as e:
                raise HTTPException(422, f"IoC 파일 분석 오류: {e}")

        if not evidence:
            raise HTTPException(400, "유효한 evidence 또는 IoC 파일이 없습니다")

        report = build_exposure_report(target, evidence)
        response = render_exposure_response(report, format, save_exposure_report(config, report) if save else None)
        payload = response_json_payload(response)
        payload["upload"] = upload_meta
        return JSONResponse(payload)

    @app.get("/api/exposure/history")
    async def exposure_history(
        target: str | None = Query(None),
        limit: int = Query(50),
    ):
        history = ExposureHistory(config.storage.sqlite_path)
        try:
            history.cleanup_old(config.storage.retention_days)
            return {
                "items": [vars(item) for item in history.list(target, limit)],
                "storage_path": config.storage.sqlite_path,
                "retention_days": config.storage.retention_days,
            }
        finally:
            history.close()

    @app.get("/api/exposure/history/{old_id}/diff/{new_id}")
    async def exposure_history_diff(old_id: str, new_id: str):
        history = ExposureHistory(config.storage.sqlite_path)
        try:
            history.cleanup_old(config.storage.retention_days)
            old_record = history.get(old_id)
            new_record = history.get(new_id)
            if old_record is None or new_record is None:
                raise HTTPException(404, "비교할 보고서를 찾을 수 없습니다")
            if old_record.summary.target_domain != new_record.summary.target_domain:
                raise HTTPException(400, "서로 다른 대상 도메인의 보고서는 비교할 수 없습니다")
            return {
                "old_summary": vars(old_record.summary),
                "new_summary": vars(new_record.summary),
                "diff": diff_exposure_reports(old_record.report, new_record.report),
            }
        finally:
            history.close()

    @app.get("/api/exposure/history/{report_id}")
    async def exposure_history_detail(report_id: str):
        history = ExposureHistory(config.storage.sqlite_path)
        try:
            history.cleanup_old(config.storage.retention_days)
            record = history.get(report_id)
            if record is None:
                raise HTTPException(404, "보고서를 찾을 수 없습니다")
            return {
                "summary": vars(record.summary),
                "report": record.report,
                "markdown": record.markdown,
            }
        finally:
            history.close()

    @app.delete("/api/exposure/history/{report_id}")
    async def exposure_history_delete(report_id: str):
        history = ExposureHistory(config.storage.sqlite_path)
        try:
            deleted = history.delete(report_id)
            if not deleted:
                raise HTTPException(404, "삭제할 보고서를 찾을 수 없습니다")
            return {"deleted": True, "report_id": report_id}
        finally:
            history.close()
