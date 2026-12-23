"""Triage baseline par règles de priorité."""

from __future__ import annotations

from soc_copilot.models import NormalizedAlert, NormalizedEvent, Priority
from soc_copilot.triage.features import alert_features

PRIORITY_FROM_SCORE: list[tuple[float, Priority]] = [
    (0.85, "critique"),
    (0.65, "haute"),
    (0.40, "moyenne"),
    (0.20, "basse"),
    (0.00, "info"),
]


def score_to_priority(score: float) -> Priority:
    for threshold, priority in PRIORITY_FROM_SCORE:
        if score >= threshold:
            return priority
    return "info"


def baseline_score(
    alert: NormalizedAlert, events_by_uid: dict[str, NormalizedEvent]
) -> tuple[float, str]:
    feats = alert_features(alert, events_by_uid)
    score = 0.15 + 0.12 * feats["severity_num"]
    reasons: list[str] = [f"sévérité initiale={alert.severity}"]
    if feats["has_lsass"]:
        score += 0.35
        reasons.append("accès LSASS observé")
    if feats["has_mimikatz"]:
        score += 0.30
        reasons.append("indicateur Mimikatz/sekurlsa")
    if feats["has_dump"]:
        score += 0.25
        reasons.append("dump mémoire suspect")
    if feats["has_psexec"]:
        score += 0.25
        reasons.append("service distant / PsExec")
    if feats["has_encoded_ps"]:
        score += 0.18
        reasons.append("PowerShell encodé")
    if feats["event_id"] in {10, 7045, 4697, 8}:
        score += 0.08
        reasons.append(f"EventID sensible {int(feats['event_id'])}")
    if feats["cmd_len"] > 180:
        score += 0.05
        reasons.append("ligne de commande longue")
    score = max(0.0, min(score, 0.99))
    return score, "; ".join(reasons)


def apply_baseline(
    alerts: list[NormalizedAlert], events: list[NormalizedEvent]
) -> list[NormalizedAlert]:
    if not alerts:
        return []
    events_by_uid = {event.event_uid: event for event in events}
    ranked: list[NormalizedAlert] = []
    for alert in alerts:
        clone = alert.model_copy()
        score, justification = baseline_score(clone, events_by_uid)
        clone.score = round(score, 4)
        clone.priority = score_to_priority(score)
        clone.justification = justification
        clone.triage_method = "baseline"
        ranked.append(clone)
    ranked.sort(key=lambda item: item.score or 0.0, reverse=True)
    return ranked
