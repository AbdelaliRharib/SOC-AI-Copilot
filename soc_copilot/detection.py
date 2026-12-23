"""Règles de détection pour transformer des journaux bruts en alertes."""

from __future__ import annotations

import re
from datetime import datetime

from soc_copilot.models import NormalizedAlert, NormalizedEvent
from soc_copilot.parsers.common import basename_path

LSASS_RE = re.compile(r"lsass\.exe", re.I)
MIMIKATZ_RE = re.compile(
    r"mimikatz|sekurlsa|logonpasswords|invoke-mimikatz|lsadump", re.I
)
PSEXEC_RE = re.compile(r"psexec|psexesvc|\\\\admin\$|svcctl", re.I)
ENCODED_PS_RE = re.compile(
    r"(-enc(odedcommand)?\b|frombase64string|bypass\s+-enc)", re.I
)
SERVICE_RE = re.compile(r"\b(sc\.exe|new-service|create service)\b", re.I)
CRED_DUMP_RE = re.compile(r"comsvcs\.dll|minidump|procdump", re.I)


def _text_blob(event: NormalizedEvent) -> str:
    raw = event.raw or {}
    parts = [
        event.process or "",
        event.parent_process or "",
        event.command_line or "",
        event.target_image or "",
        event.message or "",
        event.channel or "",
        str(raw.get("ServiceName") or ""),
        str(raw.get("ServiceFileName") or ""),
        str(raw.get("SourceImage") or ""),
        str(raw.get("TargetImage") or ""),
    ]
    return " ".join(parts)


def match_rules(event: NormalizedEvent) -> list[tuple[str, str, str]]:
    """Retourne (rule_id, titre, sévérité) pour un événement."""
    blob = _text_blob(event)
    hits: list[tuple[str, str, str]] = []
    target = event.target_image or ""
    process_name = basename_path(event.process) or ""

    if LSASS_RE.search(target):
        hits.append(
            ("R-LSASS", "Accès suspect au processus LSASS", "critique")
        )
    if MIMIKATZ_RE.search(blob):
        hits.append(
            ("R-MIMI", "Outil ou commande de dump d'identifiants", "critique")
        )
    if CRED_DUMP_RE.search(blob) and LSASS_RE.search(blob):
        hits.append(("R-DUMP", "Dump mémoire potentiel de LSASS", "critique"))
    if event.event_id in {7045, 4697} or PSEXEC_RE.search(blob):
        hits.append(
            ("R-PSEXEC", "Création ou exécution de service distant", "haute")
        )
    if ENCODED_PS_RE.search(blob):
        hits.append(
            ("R-ENCPS", "PowerShell encodé ou obfusqué", "haute")
        )
    if SERVICE_RE.search(blob) and event.event_id in {1, 4688, None}:
        hits.append(("R-SVC", "Installation de service via ligne de commande", "moyenne"))
    if process_name.lower() in {"powershell.exe", "pwsh.exe"} and event.event_id in {
        1,
        4688,
    }:
        if "hidden" in blob.lower() or "nop" in blob.lower():
            hits.append(
                ("R-PSHIDE", "PowerShell lancé de façon furtive", "moyenne")
            )
    return hits


def alerts_from_events(events: list[NormalizedEvent]) -> list[NormalizedAlert]:
    alerts: list[NormalizedAlert] = []
    counter = 1
    last_seen: dict[tuple[str, str, str], NormalizedAlert] = {}
    for event in events:
        for rule_id, title, severity in match_rules(event):
            key = (rule_id, event.host, title)
            previous = last_seen.get(key)
            if previous and abs((event.timestamp - previous.timestamp).total_seconds()) <= 8:
                if event.event_uid not in previous.evidence_event_uids:
                    previous.evidence_event_uids.append(event.event_uid)
                continue
            alert = NormalizedAlert(
                alert_id=f"ALT-{counter:05d}",
                timestamp=event.timestamp,
                title=title,
                severity=severity,
                host=event.host,
                user=event.user,
                source=rule_id,
                description=_alert_description(event, title),
                evidence_event_uids=[event.event_uid],
                raw={
                    "rule_id": rule_id,
                    "event_id": event.event_id,
                    "process": event.process,
                    "command_line": event.command_line,
                    "target_image": event.target_image,
                },
                source_format="generated",
            )
            alerts.append(alert)
            last_seen[key] = alert
            counter += 1
    return alerts


def _alert_description(event: NormalizedEvent, title: str) -> str:
    bits = [title, f"hôte={event.host}"]
    if event.event_id is not None:
        bits.append(f"EventID={event.event_id}")
    if event.process:
        bits.append(f"processus={event.process}")
    if event.command_line:
        bits.append(f"commande={event.command_line[:240]}")
    if event.target_image:
        bits.append(f"cible={event.target_image}")
    return " | ".join(bits)


def is_suspicious_event(event: NormalizedEvent) -> bool:
    return bool(match_rules(event))


def is_high_signal_event(event: NormalizedEvent) -> bool:
    high_rules = {"R-LSASS", "R-MIMI", "R-DUMP", "R-PSEXEC"}
    return any(rule_id in high_rules for rule_id, _, _ in match_rules(event))


def event_feature_text(event: NormalizedEvent) -> str:
    return _text_blob(event)


def alerts_need_events(
    alerts: list[NormalizedAlert], events: list[NormalizedEvent]
) -> list[NormalizedAlert]:
    """Rattache des événements proches si une alerte n'a pas encore de preuves."""
    if not events:
        return alerts
    by_host: dict[str, list[NormalizedEvent]] = {}
    for event in events:
        by_host.setdefault(event.host, []).append(event)
    updated: list[NormalizedAlert] = []
    for alert in alerts:
        if alert.evidence_event_uids:
            updated.append(alert)
            continue
        candidates = by_host.get(alert.host, events)
        nearest = min(
            candidates,
            key=lambda item: abs((item.timestamp - alert.timestamp).total_seconds()),
        )
        clone = alert.model_copy()
        clone.evidence_event_uids = [nearest.event_uid]
        updated.append(clone)
    return updated


def window_contains(ts: datetime, start: datetime, end: datetime) -> bool:
    return start <= ts <= end
