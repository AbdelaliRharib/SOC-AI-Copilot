"""Persistance JSON des analyses et de la validation humaine."""

from __future__ import annotations

import json
from pathlib import Path

from soc_copilot.config import RUNS_DIR, ensure_directories
from soc_copilot.models import AnalysisRun


def run_path(run_id: str) -> Path:
    return RUNS_DIR / f"{run_id}.json"


def save_run(run: AnalysisRun) -> Path:
    ensure_directories()
    path = run_path(run.run_id)
    path.write_text(run.model_dump_json(indent=2), encoding="utf-8")
    return path


def load_run(run_id: str) -> AnalysisRun:
    path = run_path(run_id)
    if not path.exists():
        raise FileNotFoundError(f"Analyse introuvable: {run_id}")
    return AnalysisRun.model_validate_json(path.read_text(encoding="utf-8"))


def list_runs() -> list[dict]:
    ensure_directories()
    items = []
    for path in sorted(RUNS_DIR.glob("*.json"), reverse=True):
        payload = json.loads(path.read_text(encoding="utf-8"))
        items.append(
            {
                "run_id": payload.get("run_id"),
                "source_name": payload.get("source_name"),
                "scenario_id": payload.get("scenario_id"),
                "created_at": payload.get("created_at"),
                "n_alerts": len(payload.get("alerts") or []),
            }
        )
    return items
