"""Parsers de journaux JSON (OTRF NDJSON / tableau) et CSV."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import Any

import pandas as pd

from soc_copilot.models import NormalizedEvent
from soc_copilot.parsers.common import (
    CHANNEL_KEYS,
    COMMAND_KEYS,
    DST_IP_KEYS,
    EVENT_ID_KEYS,
    HOST_KEYS,
    MESSAGE_KEYS,
    PARENT_KEYS,
    PROCESS_KEYS,
    SRC_IP_KEYS,
    TARGET_KEYS,
    TIMESTAMP_KEYS,
    USER_KEYS,
    clean_str,
    first_value,
    make_event_uid,
    parse_event_id,
    parse_timestamp,
)


def _records_from_json_text(text: str) -> list[dict[str, Any]]:
    stripped = text.strip()
    if not stripped:
        return []
    if stripped[0] == "[":
        payload = json.loads(stripped)
        if not isinstance(payload, list):
            raise ValueError("Le JSON de journaux doit être un tableau ou du NDJSON.")
        return [item for item in payload if isinstance(item, dict)]
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(stripped.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Ligne JSON invalide ({line_no}): {exc}") from exc
        if isinstance(item, dict):
            records.append(item)
    return records


def _event_from_record(
    record: dict[str, Any],
    index: int,
    source_format: str,
    uid_prefix: str | None = None,
) -> NormalizedEvent:
    process = clean_str(first_value(record, PROCESS_KEYS))
    parent = clean_str(first_value(record, PARENT_KEYS))
    command = clean_str(first_value(record, COMMAND_KEYS))
    message = clean_str(first_value(record, MESSAGE_KEYS)) or command or process or ""
    host = clean_str(first_value(record, HOST_KEYS)) or "inconnu"
    return NormalizedEvent(
        event_uid=make_event_uid(index, uid_prefix),
        timestamp=parse_timestamp(first_value(record, TIMESTAMP_KEYS)),
        host=host,
        user=clean_str(first_value(record, USER_KEYS)),
        event_id=parse_event_id(first_value(record, EVENT_ID_KEYS)),
        channel=clean_str(first_value(record, CHANNEL_KEYS)),
        process=process,
        parent_process=parent,
        command_line=command,
        target_image=clean_str(first_value(record, TARGET_KEYS)),
        source_ip=clean_str(first_value(record, SRC_IP_KEYS)),
        dest_ip=clean_str(first_value(record, DST_IP_KEYS)),
        message=message,
        raw=record,
        source_format=source_format,
    )


def parse_logs_json(
    source: str | Path, uid_prefix: str | None = None
) -> list[NormalizedEvent]:
    text = Path(source).read_text(encoding="utf-8", errors="replace") if _is_path(source) else str(source)
    records = _records_from_json_text(text)
    events = [
        _event_from_record(record, index, "logs_json", uid_prefix=uid_prefix)
        for index, record in enumerate(records, start=1)
    ]
    events.sort(key=lambda item: item.timestamp)
    return events


def parse_logs_csv(
    source: str | Path, uid_prefix: str | None = None
) -> list[NormalizedEvent]:
    if _is_path(source):
        frame = pd.read_csv(source)
    else:
        frame = pd.read_csv(StringIO(str(source)))
    records = frame.where(pd.notna(frame), None).to_dict(orient="records")
    events = [
        _event_from_record(record, index, "logs_csv", uid_prefix=uid_prefix)
        for index, record in enumerate(records, start=1)
    ]
    events.sort(key=lambda item: item.timestamp)
    return events


def _is_path(source: str | Path) -> bool:
    if isinstance(source, Path):
        return True
    text = str(source)
    return len(text) < 4096 and Path(text).exists()
