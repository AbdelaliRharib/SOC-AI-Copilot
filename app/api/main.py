"""API FastAPI du copilote SOC."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

from soc_copilot.config import REPORTS_DIR, SCENARIO_SOURCES, SCENARIOS_DIR, ensure_directories
from soc_copilot.parsers.common import decode_upload_bytes
from soc_copilot.pipeline import (
    analyze_scenario,
    analyze_uploaded,
    apply_alert_decision,
    validate_report,
)
from soc_copilot.report.generator import export_pdf
from soc_copilot.mitre.embeddings import EmbeddingError
from soc_copilot.report.llm import OllamaRequiredError, ollama_status
from soc_copilot.storage import list_runs, load_run
from soc_copilot.triage.ml import FrozenModelError, models_are_frozen, verify_frozen_artifacts

ensure_directories()

app = FastAPI(title="SOC-AI Copilot", version="1.0.0")


class AnalyzeScenarioRequest(BaseModel):
    scenario_id: str
    prefer: str = "logs_json"
    triage_method: str = "baseline"


class AlertDecisionRequest(BaseModel):
    status: str = Field(pattern="^(confirme|retrograde|rejete|nouveau)$")
    note: str | None = None
    priority: str | None = None


class ReportValidationRequest(BaseModel):
    note: str | None = None


@app.get("/health")
def health() -> dict:
    ollama = ollama_status()
    ml = {"frozen": models_are_frozen(), "sha256": {}, "ok": True, "detail": ""}
    try:
        ml["sha256"] = verify_frozen_artifacts()
    except FrozenModelError as exc:
        ml["ok"] = False
        ml["detail"] = str(exc)
    status = "ok" if ollama["available"] and ml["ok"] else "degraded"
    return {
        "status": status,
        "service": "SOC-AI Copilot",
        "ollama": ollama,
        "ml": ml,
    }


@app.get("/scenarios")
def scenarios() -> dict:
    items = []
    for scenario_id, meta in SCENARIO_SOURCES.items():
        folder = SCENARIOS_DIR / scenario_id
        items.append(
            {
                "scenario_id": scenario_id,
                "title": meta["title"],
                "kind": meta["kind"],
                "ready": (folder / "logs.json").exists() or (folder / "logs.csv").exists(),
                "expected_techniques": meta["expected_techniques"],
            }
        )
    return {"scenarios": items}


@app.get("/runs")
def runs() -> dict:
    return {"runs": list_runs()}


@app.post("/analyze/scenario")
def analyze_scenario_endpoint(payload: AnalyzeScenarioRequest) -> dict:
    try:
        run = analyze_scenario(
            payload.scenario_id,
            prefer=payload.prefer,
            triage_method=payload.triage_method,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except OllamaRequiredError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except EmbeddingError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return json.loads(run.model_dump_json())


@app.post("/analyze/upload")
async def analyze_upload(
    file: UploadFile = File(...),
    logs: UploadFile | None = File(None),
    triage_method: str = "baseline",
) -> dict:
    content = decode_upload_bytes(await file.read())
    logs_content = None
    logs_filename = None
    if logs is not None and logs.filename:
        logs_content = decode_upload_bytes(await logs.read())
        logs_filename = logs.filename
    try:
        run = analyze_uploaded(
            filename=file.filename or "upload.json",
            content=content,
            logs_filename=logs_filename,
            logs_content=logs_content,
            triage_method=triage_method,
        )
    except OllamaRequiredError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except EmbeddingError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return json.loads(run.model_dump_json())


@app.get("/runs/{run_id}")
def get_run(run_id: str) -> dict:
    try:
        run = load_run(run_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return json.loads(run.model_dump_json())


@app.post("/runs/{run_id}/alerts/{alert_id}")
def decide_alert(run_id: str, alert_id: str, payload: AlertDecisionRequest) -> dict:
    try:
        run = load_run(run_id)
        run = apply_alert_decision(
            run,
            alert_id=alert_id,
            status=payload.status,
            note=payload.note,
            new_priority=payload.priority,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return json.loads(run.model_dump_json())


@app.post("/runs/{run_id}/report/validate")
def validate_run_report(run_id: str, payload: ReportValidationRequest) -> dict:
    try:
        run = load_run(run_id)
        run = validate_report(run, note=payload.note)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return json.loads(run.model_dump_json())


def _require_validated_report(run) -> None:
    if not run.report:
        raise HTTPException(status_code=404, detail="Rapport absent")
    if not run.report.validated:
        raise HTTPException(
            status_code=403,
            detail="Téléchargement refusé : le rapport doit être validé par un analyste.",
        )


@app.get("/runs/{run_id}/report.md")
def download_markdown(run_id: str) -> Response:
    try:
        run = load_run(run_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _require_validated_report(run)
    return Response(
        content=run.report.markdown,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{run_id}.md"',
        },
    )


@app.get("/runs/{run_id}/report.pdf")
def download_pdf(run_id: str) -> Response:
    try:
        run = load_run(run_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _require_validated_report(run)
    pdf_bytes = export_pdf(run.report.markdown, REPORTS_DIR / f"{run_id}.pdf")
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{run_id}.pdf"'},
    )


@app.get("/runs/{run_id}/evidence.json")
def download_evidence(run_id: str) -> Response:
    try:
        run = load_run(run_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _require_validated_report(run)
    payload = {
        "run_id": run.run_id,
        "evidence": [item.model_dump(mode="json") for item in run.evidence],
        "events": [
            event.model_dump(mode="json")
            for event in run.events
            if event.event_uid in {item.event_uid for item in run.evidence}
        ],
    }
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{run_id}-evidence.json"'
        },
    )


@app.get("/evaluation")
def evaluation() -> dict:
    path = REPORTS_DIR / "evaluation.json"
    if not path.exists():
        raise HTTPException(
            status_code=404,
            detail="Aucune évaluation. Lancez scripts/evaluate.py.",
        )
    return json.loads(path.read_text(encoding="utf-8"))
