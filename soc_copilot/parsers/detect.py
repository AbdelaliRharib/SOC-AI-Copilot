"""Détection automatique du format d'entrée JSON/CSV."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from soc_copilot.models import InputKind, NormalizedAlert, NormalizedEvent
from soc_copilot.parsers.alerts import parse_alerts_csv, parse_alerts_json
from soc_copilot.parsers.common import remap_legacy_event_uid
from soc_copilot.parsers.logs import parse_logs_csv, parse_logs_json

ALERT_HINTS = {"alert_id", "rule_name", "title", "severity"}
LOG_HINTS = {"eventid", "event_id", "channel", "hostname", "commandline", "image"}


def _json_sample_keys(text: str) -> set[str]:
    stripped = text.strip()
    if not stripped:
        return set()
    if stripped[0] == "[":
        payload = json.loads(stripped)
        if payload and isinstance(payload[0], dict):
            return {str(key).lower() for key in payload[0]}
        return set()
    first = stripped.splitlines()[0]
    payload = json.loads(first)
    if isinstance(payload, dict):
        return {str(key).lower() for key in payload}
    return set()


def detect_input_kind(filename: str, content: str) -> InputKind:
    suffix = Path(filename).suffix.lower()
    name = Path(filename).name.lower()
    if suffix == ".csv":
        frame = pd.read_csv(pd.io.common.StringIO(content), nrows=5)
        columns = {str(col).lower() for col in frame.columns}
        if columns & {"alert_id", "rule_name"} or (
            "title" in columns and "eventid" not in columns and "event_id" not in columns
        ):
            return "alerts_csv"
        return "logs_csv"
    stripped = content.strip()
    if "alert" in name:
        return "alerts_json"
    if stripped == "[]":
        return "alerts_json"
    keys = _json_sample_keys(content)
    if keys & {"alert_id", "rule_name"} and not (keys & {"eventid", "channel"}):
        return "alerts_json"
    if "title" in keys and "severity" in keys and "eventid" not in keys:
        return "alerts_json"
    return "logs_json"


def _remap_alert_evidence(
    alerts: list[NormalizedAlert], uid_prefix: str | None
) -> list[NormalizedAlert]:
    if not uid_prefix:
        return alerts
    remapped: list[NormalizedAlert] = []
    for alert in alerts:
        clone = alert.model_copy()
        clone.evidence_event_uids = [
            remap_legacy_event_uid(uid, uid_prefix) for uid in clone.evidence_event_uids
        ]
        remapped.append(clone)
    return remapped


def load_input(
    filename: str, content: str, uid_prefix: str | None = None
) -> tuple[InputKind, list[NormalizedEvent], list[NormalizedAlert]]:
    kind = detect_input_kind(filename, content)
    if kind == "logs_json":
        return kind, parse_logs_json(content, uid_prefix=uid_prefix), []
    if kind == "logs_csv":
        return kind, parse_logs_csv(content, uid_prefix=uid_prefix), []
    if kind == "alerts_json":
        return kind, [], _remap_alert_evidence(parse_alerts_json(content), uid_prefix)
    return kind, [], _remap_alert_evidence(parse_alerts_csv(content), uid_prefix)


def load_uploaded_inputs(
    filename: str,
    content: str,
    logs_filename: str | None = None,
    logs_content: str | None = None,
) -> tuple[InputKind, list[NormalizedEvent], list[NormalizedAlert]]:
    kind, events, alerts = load_input(filename, content)
    if not str(kind).startswith("alerts"):
        return kind, events, alerts
    if not logs_content:
        return kind, events, alerts
    logs_kind, events, _ = load_input(logs_filename or "logs.json", logs_content)
    if not str(logs_kind).startswith("logs"):
        raise ValueError(
            "Le fichier associé doit être un journal JSON ou CSV, pas un fichier d'alertes."
        )
    return kind, events, alerts
