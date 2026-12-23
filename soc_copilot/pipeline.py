"""Pipeline bout-en-bout : ingestion, triage, MITRE, rapport."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from soc_copilot.config import SCENARIOS_DIR, ensure_directories
from soc_copilot.detection import alerts_from_events, alerts_need_events
from soc_copilot.grouping import build_timeline, cluster_alerts
from soc_copilot.mitre.rag import retrieve_techniques
from soc_copilot.models import AnalysisRun, NormalizedAlert, NormalizedEvent
from soc_copilot.parsers.detect import load_input, load_uploaded_inputs
from soc_copilot.report.generator import build_report
from soc_copilot.report.llm import require_ollama
from soc_copilot.storage import save_run
from soc_copilot.triage.baseline import apply_baseline
from soc_copilot.triage.ml import apply_ml, train_models


def load_scenario(scenario_id: str, prefer: str = "logs_json") -> tuple[str, str, dict]:
    folder = SCENARIOS_DIR / scenario_id
    meta_path = folder / "ground_truth.json"
    if not folder.exists():
        raise FileNotFoundError(
            f"Scénario {scenario_id} absent. Lancez scripts/prepare_scenarios.py."
        )
    mapping = {
        "logs_json": "logs.json",
        "logs_csv": "logs.csv",
        "alerts_json": "alerts.json",
        "alerts_csv": "alerts.csv",
    }
    filename = mapping.get(prefer, "logs.json")
    candidates = [filename]
    if prefer == "logs_json":
        candidates.extend(["logs.json", "logs.jsonl", "logs.csv"])
    elif prefer == "logs_csv":
        candidates.extend(["logs.csv", "logs.json"])
    seen: set[str] = set()
    last_error: Exception | None = None
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        path = folder / candidate
        if not path.exists():
            continue
        try:
            content = path.read_text(encoding="utf-8")
            meta = (
                json.loads(meta_path.read_text(encoding="utf-8"))
                if meta_path.exists()
                else {}
            )
            return candidate, content, meta
        except PermissionError as exc:
            last_error = exc
            continue
    if last_error:
        raise last_error
    raise FileNotFoundError(f"Aucun fichier lisible pour le scénario {scenario_id}")


def _analyze_normalized(
    filename: str,
    kind,
    events,
    alerts,
    source_name: str | None = None,
    scenario_id: str | None = None,
    scenario_kind: str | None = None,
    triage_method: str = "baseline",
    persist: bool = True,
    started: float | None = None,
) -> AnalysisRun:
    ensure_directories()
    require_ollama()
    started = started or time.perf_counter()
    if events and not alerts:
        alerts = alerts_from_events(events)
    elif alerts and events:
        alerts = alerts_need_events(alerts, events)
    elif alerts and not events:
        events = []

    if triage_method == "baseline":
        alerts = apply_baseline(alerts, events)
    else:
        baseline_ranked = apply_baseline(alerts, events)
        alerts = apply_ml(baseline_ranked, events, method=triage_method)

    alerts, clusters = cluster_alerts(alerts, events)
    alerts.sort(key=lambda item: item.score or 0.0, reverse=True)
    timeline = build_timeline(alerts, events)
    techniques = retrieve_techniques(alerts, events)

    run = AnalysisRun(
        run_id=uuid.uuid4().hex[:12],
        created_at=datetime.now(timezone.utc),
        source_name=source_name or filename,
        input_kind=kind,
        scenario_id=scenario_id,
        events=events,
        alerts=alerts,
        clusters=clusters,
        timeline=timeline,
        techniques=techniques,
        triage_method=triage_method,
    )
    run.report = build_report(run, scenario_kind=scenario_kind)
    run.latency_ms = round((time.perf_counter() - started) * 1000, 2)
    if persist:
        save_run(run)
    return run


def analyze_content(
    filename: str,
    content: str,
    source_name: str | None = None,
    scenario_id: str | None = None,
    scenario_kind: str | None = None,
    triage_method: str = "baseline",
    persist: bool = True,
) -> AnalysisRun:
    started = time.perf_counter()
    kind, events, alerts = load_input(filename, content, uid_prefix=scenario_id)
    return _analyze_normalized(
        filename=filename,
        kind=kind,
        events=events,
        alerts=alerts,
        source_name=source_name,
        scenario_id=scenario_id,
        scenario_kind=scenario_kind,
        triage_method=triage_method,
        persist=persist,
        started=started,
    )


def analyze_uploaded(
    filename: str,
    content: str,
    logs_filename: str | None = None,
    logs_content: str | None = None,
    triage_method: str = "baseline",
    persist: bool = True,
) -> AnalysisRun:
    started = time.perf_counter()
    kind, events, alerts = load_uploaded_inputs(
        filename,
        content,
        logs_filename=logs_filename,
        logs_content=logs_content,
    )
    source_name = filename
    if logs_filename and str(kind).startswith("alerts"):
        source_name = f"{filename} + {logs_filename}"
    return _analyze_normalized(
        filename=filename,
        kind=kind,
        events=events,
        alerts=alerts,
        source_name=source_name,
        triage_method=triage_method,
        persist=persist,
        started=started,
    )


def analyze_scenario(
    scenario_id: str,
    prefer: str = "logs_json",
    triage_method: str = "baseline",
    persist: bool = True,
) -> AnalysisRun:
    filename, content, meta = load_scenario(scenario_id, prefer=prefer)
    if prefer.startswith("alerts"):
        logs_name, logs_content, _ = load_scenario(scenario_id, prefer="logs_json")
        _, events, _ = load_input(logs_name, logs_content, uid_prefix=scenario_id)
        _, _, alerts = load_input(filename, content, uid_prefix=scenario_id)
        return _analyze_normalized(
            filename=filename,
            kind=prefer,  # type: ignore[arg-type]
            events=events,
            alerts=alerts,
            source_name=meta.get("title") or scenario_id,
            scenario_id=scenario_id,
            scenario_kind=meta.get("kind"),
            triage_method=triage_method,
            persist=persist,
        )
    return analyze_content(
        filename=filename,
        content=content,
        source_name=meta.get("title") or scenario_id,
        scenario_id=scenario_id,
        scenario_kind=meta.get("kind"),
        triage_method=triage_method,
        persist=persist,
    )


def apply_alert_decision(
    run: AnalysisRun,
    alert_id: str,
    status: str,
    note: str | None = None,
    new_priority: str | None = None,
) -> AnalysisRun:
    updated: list[NormalizedAlert] = []
    found = False
    for alert in run.alerts:
        clone = alert.model_copy()
        if clone.alert_id == alert_id:
            found = True
            clone.status = status  # type: ignore[assignment]
            if note:
                clone.analyst_note = note
            if new_priority:
                clone.priority = new_priority  # type: ignore[assignment]
            if status == "retrograde" and not new_priority:
                order = ["critique", "haute", "moyenne", "basse", "info"]
                current = clone.priority or "moyenne"
                idx = min(order.index(current) + 1, len(order) - 1)
                clone.priority = order[idx]  # type: ignore[assignment]
        updated.append(clone)
    if not found:
        raise KeyError(f"Alerte introuvable: {alert_id}")
    run.alerts = updated
    run.timeline = build_timeline(run.alerts, run.events)
    run.techniques = retrieve_techniques(run.alerts, run.events)
    kind = None
    if run.scenario_id:
        _, _, meta = load_scenario(run.scenario_id)
        kind = meta.get("kind")
    previous_validated = run.report.validated if run.report else False
    previous_note = run.report.validator_note if run.report else None
    run.report = build_report(run, scenario_kind=kind)
    if run.report:
        run.report.validated = previous_validated
        run.report.validator_note = previous_note
    save_run(run)
    return run


def validate_report(run: AnalysisRun, note: str | None = None) -> AnalysisRun:
    if not run.report:
        run.report = build_report(run)
    run.report.validated = True
    run.report.validator_note = note
    save_run(run)
    return run


def maybe_train_from_scenarios() -> dict:
    """Entraîne uniquement sur le split train annoté. Les scénarios de démo sont exclus."""
    from soc_copilot.triage.labeled import load_split_examples
    from soc_copilot.triage.ml import refuse_if_frozen

    refuse_if_frozen()
    alerts, events, labels, _rows = load_split_examples("train")
    return train_models(alerts, events, labels=labels)


def scenario_file(scenario_id: str, name: str) -> Path:
    return SCENARIOS_DIR / scenario_id / name
