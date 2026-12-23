"""Regroupement d'alertes et construction de la chronologie."""

from __future__ import annotations

from collections import defaultdict

from soc_copilot.config import CLUSTER_WINDOW_SECONDS
from soc_copilot.models import Cluster, NormalizedAlert, NormalizedEvent, TimelineStep


def cluster_alerts(
    alerts: list[NormalizedAlert], events: list[NormalizedEvent]
) -> tuple[list[NormalizedAlert], list[Cluster]]:
    if not alerts:
        return alerts, []

    events_by_uid = {event.event_uid: event for event in events}
    ordered = sorted(alerts, key=lambda item: (item.host, item.timestamp, item.alert_id))
    clusters: list[Cluster] = []
    current: list[NormalizedAlert] = []

    def flush() -> None:
        if not current:
            return
        cluster_id = f"C-{len(clusters) + 1:03d}"
        event_uids: list[str] = []
        for alert in current:
            alert.cluster_id = cluster_id
            for uid in alert.evidence_event_uids:
                if uid not in event_uids:
                    event_uids.append(uid)
        start = min(item.timestamp for item in current)
        end = max(item.timestamp for item in current)
        host = current[0].host
        titles = sorted({item.title for item in current})
        clusters.append(
            Cluster(
                cluster_id=cluster_id,
                host=host,
                start=start,
                end=end,
                alert_ids=[item.alert_id for item in current],
                event_uids=event_uids,
                summary=f"{len(current)} alerte(s) sur {host}: " + "; ".join(titles[:4]),
            )
        )

    for alert in ordered:
        if not current:
            current = [alert]
            continue
        same_host = alert.host == current[-1].host
        delta = abs((alert.timestamp - current[-1].timestamp).total_seconds())
        same_user = (alert.user or "") == (current[-1].user or "")
        if same_host and delta <= CLUSTER_WINDOW_SECONDS and (same_user or not alert.user):
            current.append(alert)
        else:
            flush()
            current = [alert]
    flush()

    # Enrich cluster summaries with process names when events are available.
    for cluster in clusters:
        processes = []
        for uid in cluster.event_uids:
            event = events_by_uid.get(uid)
            if event and event.process:
                processes.append(event.process)
        if processes:
            cluster.summary += " | processus: " + ", ".join(sorted(set(processes))[:3])
    return ordered, clusters


def build_timeline(
    alerts: list[NormalizedAlert], events: list[NormalizedEvent]
) -> list[TimelineStep]:
    events_by_uid = {event.event_uid: event for event in events}
    steps: list[TimelineStep] = []
    source_alerts = [alert for alert in alerts if alert.status != "rejete"]
    source_alerts.sort(key=lambda item: item.timestamp)
    if source_alerts:
        for alert in source_alerts:
            detail_parts = [alert.description]
            for uid in alert.evidence_event_uids:
                event = events_by_uid.get(uid)
                if event and event.command_line:
                    detail_parts.append(event.command_line[:300])
            steps.append(
                TimelineStep(
                    timestamp=alert.timestamp,
                    title=f"[{alert.priority or alert.severity}] {alert.title}",
                    host=alert.host,
                    event_uids=list(alert.evidence_event_uids),
                    detail=" | ".join(detail_parts)[:500],
                )
            )
        return steps

    for event in sorted(events, key=lambda item: item.timestamp)[:50]:
        steps.append(
            TimelineStep(
                timestamp=event.timestamp,
                title=f"EventID {event.event_id or 'n/a'}",
                host=event.host,
                event_uids=[event.event_uid],
                detail=(event.command_line or event.message or event.process or "")[:500],
            )
        )
    return steps


def evidence_from_alerts(
    alerts: list[NormalizedAlert], events: list[NormalizedEvent]
) -> dict[str, NormalizedEvent]:
    events_by_uid = {event.event_uid: event for event in events}
    selected: dict[str, NormalizedEvent] = {}
    for alert in alerts:
        if alert.status == "rejete":
            continue
        for uid in alert.evidence_event_uids:
            event = events_by_uid.get(uid)
            if event:
                selected[uid] = event
    return selected


def group_events_by_host(events: list[NormalizedEvent]) -> dict[str, list[NormalizedEvent]]:
    grouped: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in events:
        grouped[event.host].append(event)
    return grouped
