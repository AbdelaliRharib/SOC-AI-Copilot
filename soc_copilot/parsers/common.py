"""Utilitaires de normalisation des champs de journaux et d'alertes."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pandas as pd


TIMESTAMP_KEYS = (
    "timestamp",
    "time",
    "@timestamp",
    "EventTime",
    "UtcTime",
    "event_time",
    "datetime",
)
HOST_KEYS = ("host", "hostname", "Hostname", "Computer", "computer_name", "dest")
USER_KEYS = (
    "user",
    "User",
    "username",
    "TargetUserName",
    "SubjectUserName",
    "AccountName",
)
EVENT_ID_KEYS = ("event_id", "EventID", "eventid", "EventCode")
CHANNEL_KEYS = ("channel", "Channel", "log_name")
PROCESS_KEYS = (
    "process",
    "Image",
    "SourceImage",
    "NewProcessName",
    "ProcessName",
    "image",
)
PARENT_KEYS = ("parent_process", "ParentImage", "ParentProcessName")
COMMAND_KEYS = (
    "command_line",
    "CommandLine",
    "ProcessCommandLine",
    "cmdline",
    "ServiceFileName",
    "ServiceName",
)
TARGET_KEYS = ("target_image", "TargetImage", "TargetFilename")
SRC_IP_KEYS = ("source_ip", "SourceIp", "SourceAddress", "src_ip", "IpAddress")
DST_IP_KEYS = ("dest_ip", "DestinationIp", "DestinationAddress", "dst_ip")
MESSAGE_KEYS = ("message", "Message", "description", "msg")


def decode_upload_bytes(data: bytes) -> str:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16")
    for encoding in ("utf-8-sig", "utf-8", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def first_value(record: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in record and record[key] not in (None, "", "nan"):
            value = record[key]
            if isinstance(value, float) and pd.isna(value):
                continue
            return value
    lowered = {str(k).lower(): v for k, v in record.items()}
    for key in keys:
        value = lowered.get(key.lower())
        if value not in (None, "", "nan") and not (
            isinstance(value, float) and pd.isna(value)
        ):
            return value
    return None


def parse_timestamp(value: Any) -> datetime:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    text = str(value).strip()
    if not text:
        return datetime.now(timezone.utc)
    text = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        pass
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(text[:26], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    parsed = pd.to_datetime(text, utc=True, errors="coerce")
    if pd.isna(parsed):
        return datetime.now(timezone.utc)
    return parsed.to_pydatetime()


def parse_event_id(value: Any) -> int | None:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None


def clean_str(value: Any) -> str | None:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    text = str(value).strip()
    return text or None


def basename_path(value: str | None) -> str | None:
    if not value:
        return None
    return value.replace("/", "\\").split("\\")[-1]


def make_event_uid(index: int, prefix: str | None = None) -> str:
    if prefix:
        safe = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in prefix)
        return f"E-{safe}-{index:06d}"
    return f"E-{index:06d}"


def remap_legacy_event_uid(uid: str, prefix: str | None) -> str:
    if not prefix:
        return uid
    text = str(uid).strip()
    if text.startswith("E-") and text[2:].isdigit() and len(text) == 8:
        return make_event_uid(int(text[2:]), prefix)
    return text
