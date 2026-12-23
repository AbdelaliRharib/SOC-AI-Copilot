"""Features tabulaires pour le triage ML."""

from __future__ import annotations

import re

import numpy as np
import pandas as pd

from soc_copilot.detection import (
    CRED_DUMP_RE,
    ENCODED_PS_RE,
    LSASS_RE,
    MIMIKATZ_RE,
    PSEXEC_RE,
)
from soc_copilot.models import NormalizedAlert, NormalizedEvent
from soc_copilot.parsers.common import basename_path

SEVERITY_MAP = {
    "critique": 4,
    "critical": 4,
    "haute": 3,
    "high": 3,
    "moyenne": 2,
    "medium": 2,
    "basse": 1,
    "low": 1,
    "info": 0,
}

FEATURE_COLUMNS = [
    "severity_num",
    "event_id",
    "cmd_len",
    "has_lsass",
    "has_mimikatz",
    "has_psexec",
    "has_encoded_ps",
    "has_dump",
    "is_powershell",
    "hour",
    "evidence_count",
    "title_len",
]


def _blob(alert: NormalizedAlert, event: NormalizedEvent | None) -> str:
    parts = [alert.title, alert.description, alert.source]
    if event:
        parts.extend(
            [
                event.process or "",
                event.command_line or "",
                event.target_image or "",
                event.message or "",
            ]
        )
    raw = alert.raw or {}
    parts.extend(str(raw.get(key, "")) for key in ("command_line", "process", "target_image"))
    return " ".join(parts)


def alert_features(
    alert: NormalizedAlert, events_by_uid: dict[str, NormalizedEvent]
) -> dict[str, float]:
    event = None
    for uid in alert.evidence_event_uids:
        if uid in events_by_uid:
            event = events_by_uid[uid]
            break
    blob = _blob(alert, event)
    process = ""
    event_id = 0
    cmd_len = 0
    hour = alert.timestamp.hour
    if event:
        process = basename_path(event.process) or ""
        event_id = event.event_id or 0
        cmd_len = len(event.command_line or "")
        hour = event.timestamp.hour
    elif alert.raw:
        process = basename_path(str(alert.raw.get("process") or "")) or ""
        event_id = int(alert.raw.get("event_id") or 0)
        cmd_len = len(str(alert.raw.get("command_line") or ""))
    return {
        "severity_num": float(SEVERITY_MAP.get(alert.severity.lower(), 2)),
        "event_id": float(event_id),
        "cmd_len": float(cmd_len),
        "has_lsass": float(bool(LSASS_RE.search(blob))),
        "has_mimikatz": float(bool(MIMIKATZ_RE.search(blob))),
        "has_psexec": float(bool(PSEXEC_RE.search(blob))),
        "has_encoded_ps": float(bool(ENCODED_PS_RE.search(blob))),
        "has_dump": float(bool(CRED_DUMP_RE.search(blob))),
        "is_powershell": float(process.lower() in {"powershell.exe", "pwsh.exe"}),
        "hour": float(hour),
        "evidence_count": float(len(alert.evidence_event_uids)),
        "title_len": float(len(alert.title)),
    }


def features_frame(
    alerts: list[NormalizedAlert], events: list[NormalizedEvent]
) -> pd.DataFrame:
    events_by_uid = {event.event_uid: event for event in events}
    rows = [alert_features(alert, events_by_uid) for alert in alerts]
    if not rows:
        return pd.DataFrame(columns=FEATURE_COLUMNS)
    frame = pd.DataFrame(rows)
    return frame[FEATURE_COLUMNS]


def weak_label(alert: NormalizedAlert, events_by_uid: dict[str, NormalizedEvent]) -> int:
    """1 = incident probable, 0 = bruit. Labels faibles documentés comme limite."""
    feats = alert_features(alert, events_by_uid)
    if feats["has_lsass"] or feats["has_mimikatz"] or feats["has_psexec"] or feats["has_dump"]:
        return 1
    if feats["severity_num"] >= 3:
        return 1
    if re.search(r"bénin|benign|background", alert.title, re.I):
        return 0
    return 0


def matrix(frame: pd.DataFrame) -> np.ndarray:
    if frame.empty:
        return np.zeros((0, len(FEATURE_COLUMNS)))
    return frame[FEATURE_COLUMNS].to_numpy(dtype=float)
