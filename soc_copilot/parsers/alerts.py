"""Parsers des deux formats d'alertes : JSON et CSV SIEM."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import Any

import pandas as pd

from soc_copilot.models import NormalizedAlert
from soc_copilot.parsers.common import (
    HOST_KEYS,
    TIMESTAMP_KEYS,
    USER_KEYS,
    clean_str,
    first_value,
    parse_timestamp,
)
from soc_copilot.parsers.logs import _is_path, _records_from_json_text

ALERT_ID_KEYS = ("alert_id", "id", "AlertId", "signature_id")
TITLE_KEYS = ("title", "rule_name", "alert", "name", "signature")
SEVERITY_KEYS = ("severity", "Severity", "priority", "level")
SOURCE_KEYS = ("source", "sensor", "product", "sourcetype")
DESCRIPTION_KEYS = ("description", "raw", "message", "details")
EVIDENCE_KEYS = ("evidence_event_uids", "event_uids", "event_ids")


def _split_evidence(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value).strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return [str(item).strip() for item in parsed if str(item).strip()]
        except json.JSONDecodeError:
            pass
    return [part.strip() for part in text.replace(";", ",").split(",") if part.strip()]


def _alert_from_record(
    record: dict[str, Any], index: int, source_format: str
) -> NormalizedAlert:
    alert_id = clean_str(first_value(record, ALERT_ID_KEYS)) or f"A-{index:05d}"
    title = clean_str(first_value(record, TITLE_KEYS)) or "Alerte sans titre"
    description = clean_str(first_value(record, DESCRIPTION_KEYS)) or title
    raw_value = record.get("raw")
    raw = raw_value if isinstance(raw_value, dict) else record
    return NormalizedAlert(
        alert_id=alert_id,
        timestamp=parse_timestamp(first_value(record, TIMESTAMP_KEYS)),
        title=title,
        severity=(clean_str(first_value(record, SEVERITY_KEYS)) or "moyenne").lower(),
        host=clean_str(first_value(record, HOST_KEYS)) or "inconnu",
        user=clean_str(first_value(record, USER_KEYS)),
        source=clean_str(first_value(record, SOURCE_KEYS)) or source_format,
        description=description,
        evidence_event_uids=_split_evidence(first_value(record, EVIDENCE_KEYS)),
        raw=raw if isinstance(raw, dict) else {"raw": raw_value},
        source_format=source_format,
    )


def parse_alerts_json(source: str | Path) -> list[NormalizedAlert]:
    text = Path(source).read_text(encoding="utf-8", errors="replace") if _is_path(source) else str(source)
    records = _records_from_json_text(text)
    alerts = [
        _alert_from_record(record, index, "alerts_json")
        for index, record in enumerate(records, start=1)
    ]
    alerts.sort(key=lambda item: item.timestamp)
    return alerts


def parse_alerts_csv(source: str | Path) -> list[NormalizedAlert]:
    if _is_path(source):
        frame = pd.read_csv(source)
    else:
        frame = pd.read_csv(StringIO(str(source)))
    records = frame.where(pd.notna(frame), None).to_dict(orient="records")
    alerts = [
        _alert_from_record(record, index, "alerts_csv")
        for index, record in enumerate(records, start=1)
    ]
    alerts.sort(key=lambda item: item.timestamp)
    return alerts
