"""Chargement du corpus ML annoté, split par dataset."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from soc_copilot.config import ROOT
from soc_copilot.detection import alerts_from_events
from soc_copilot.models import NormalizedAlert, NormalizedEvent
from soc_copilot.parsers.logs import parse_logs_csv, parse_logs_json

ML_DIR = ROOT / "data" / "ml"
LABELS_PATH = ML_DIR / "labels.csv"
SPLIT_PATH = ML_DIR / "split.json"
CATALOG_PATH = ML_DIR / "catalog.json"
CORPUS_DIR = ML_DIR / "corpus"

DEMO_SCENARIOS = {"incident_mimikatz", "incident_psexec", "benign_background"}
DEMO_DATASETS = {"empire_mimikatz_logonpasswords", "empire_psexec_dcerpc_tcp_svcctl"}


def load_split() -> dict:
    return json.loads(SPLIT_PATH.read_text(encoding="utf-8"))


def load_labels() -> list[dict[str, str]]:
    with LABELS_PATH.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise RuntimeError("labels.csv est vide")
    missing = [row["row_id"] for row in rows if row.get("label") not in {"0", "1"}]
    if missing:
        raise RuntimeError(f"Labels manquants ou invalides: {missing[:8]}")
    return rows


def dataset_log_path(dataset_id: str) -> Path:
    csv_path = CORPUS_DIR / f"{dataset_id}.csv"
    if csv_path.exists():
        return csv_path
    jsonl_path = CORPUS_DIR / f"{dataset_id}.jsonl"
    if jsonl_path.exists():
        return jsonl_path
    raise FileNotFoundError(f"Journaux introuvables pour {dataset_id}")


def parse_dataset_logs(dataset_id: str) -> list[NormalizedEvent]:
    path = dataset_log_path(dataset_id)
    if path.suffix.lower() == ".csv":
        return parse_logs_csv(path, uid_prefix=dataset_id)
    return parse_logs_json(path, uid_prefix=dataset_id)


def load_split_examples(split_name: str) -> tuple[list[NormalizedAlert], list[NormalizedEvent], list[int], list[dict]]:
    split = load_split()
    labels = load_labels()
    allowed = set(split[split_name])
    if allowed & DEMO_DATASETS or allowed & DEMO_SCENARIOS:
        raise RuntimeError("Un scénario ou dataset de démo est présent dans le split ML")

    rows = [row for row in labels if row["split"] == split_name]
    unexpected = [row["row_id"] for row in rows if row["dataset_id"] not in allowed]
    if unexpected:
        raise RuntimeError(f"Lignes hors split {split_name}: {unexpected[:8]}")

    alerts: list[NormalizedAlert] = []
    events: list[NormalizedEvent] = []
    y: list[int] = []
    kept_rows: list[dict] = []

    by_dataset: dict[str, list[dict]] = {}
    for row in rows:
        by_dataset.setdefault(row["dataset_id"], []).append(row)

    for dataset_id, dataset_rows in by_dataset.items():
        dataset_events = parse_dataset_logs(dataset_id)
        dataset_alerts = alerts_from_events(dataset_events)
        alerts_by_id = {alert.alert_id: alert for alert in dataset_alerts}
        events.extend(dataset_events)
        for row in dataset_rows:
            alert = alerts_by_id.get(row["alert_id"])
            if alert is None:
                raise RuntimeError(
                    f"Alerte {row['alert_id']} introuvable pour {dataset_id} ({row['row_id']})"
                )
            clone = alert.model_copy()
            clone.alert_id = f"{dataset_id}:{alert.alert_id}"
            alerts.append(clone)
            y.append(int(row["label"]))
            kept_rows.append(row)

    if len(alerts) != len(rows):
        raise RuntimeError("Le nombre d'alertes ne correspond pas à labels.csv")
    return alerts, events, y, kept_rows


def class_counts(labels: list[int]) -> dict[str, int]:
    positives = sum(1 for value in labels if value == 1)
    negatives = sum(1 for value in labels if value == 0)
    return {"n": len(labels), "positifs": positives, "negatifs": negatives}
