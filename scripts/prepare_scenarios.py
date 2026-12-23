"""Prépare les 3 scénarios de soutenance à partir des datasets OTRF."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_copilot.config import RAW_DIR, SCENARIO_SOURCES, SCENARIOS_DIR, ensure_directories
from soc_copilot.detection import (
    alerts_from_events,
    is_high_signal_event,
    is_suspicious_event,
)
from soc_copilot.parsers.logs import parse_logs_json
from scripts.download_otrf import download_zip

MAX_BACKGROUND = 250
MAX_TOTAL = 1200


def _find_raw_json(scenario_id: str) -> Path:
    folder = RAW_DIR / scenario_id
    files = list(folder.glob("*.json"))
    if files:
        return files[0]
    url = SCENARIO_SOURCES[scenario_id]["url"]
    return download_zip(url, folder)


def _sample_incident(events):
    high_signal = [event for event in events if is_high_signal_event(event)]
    suspicious = [event for event in events if is_suspicious_event(event)]
    anchors = high_signal or suspicious
    if not anchors:
        return events[:MAX_TOTAL]
    attack_times = [event.timestamp for event in anchors]
    selected = []
    background = []
    high_ids = {id(event) for event in high_signal}
    suspicious_ids = {id(event) for event in suspicious}
    for event in events:
        near_attack = any(
            abs((event.timestamp - attack_ts).total_seconds()) <= 120
            for attack_ts in attack_times
        )
        if id(event) in high_ids or near_attack:
            selected.append(event)
        else:
            background.append(event)
    kept_attack = [event for event in selected if id(event) in high_ids]
    other_suspicious = [
        event
        for event in selected
        if id(event) in suspicious_ids and id(event) not in high_ids
    ]
    neighbors = [
        event
        for event in selected
        if id(event) not in suspicious_ids
    ]
    selected = kept_attack + other_suspicious[:80] + neighbors
    if len(selected) < MAX_TOTAL:
        selected += background[: MAX_TOTAL - len(selected)]
    selected = selected[:MAX_TOTAL]
    # Réinjecter tout événement à fort signal éventuellement coupé par le plafond.
    selected_ids = {id(event) for event in selected}
    for event in high_signal:
        if id(event) not in selected_ids:
            selected.append(event)
    selected.sort(key=lambda item: item.timestamp)
    return selected


def _sample_benign(events):
    suspicious = [event for event in events if is_suspicious_event(event)]
    if suspicious:
        first_attack = min(event.timestamp for event in suspicious)
        benign = [
            event
            for event in events
            if event.timestamp < first_attack and not is_suspicious_event(event)
        ]
    else:
        benign = [event for event in events if not is_suspicious_event(event)]
    if len(benign) < 40:
        benign = [event for event in events if not is_suspicious_event(event)]
    benign.sort(key=lambda item: item.timestamp)
    return benign[:MAX_BACKGROUND]


def _write_jsonl(path: Path, events) -> None:
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event.raw, ensure_ascii=False) + "\n")
    tmp_path.replace(path)


def _write_csv_logs(path: Path, events) -> None:
    rows = []
    for event in events:
        rows.append(
            {
                "timestamp": event.timestamp.isoformat(),
                "host": event.host,
                "user": event.user,
                "event_id": event.event_id,
                "channel": event.channel,
                "process": event.process,
                "parent_process": event.parent_process,
                "command_line": event.command_line,
                "target_image": event.target_image,
                "source_ip": event.source_ip,
                "dest_ip": event.dest_ip,
                "message": event.message,
            }
        )
    pd.DataFrame(rows).to_csv(path, index=False)


def _write_alerts(folder: Path, events) -> None:
    alerts = alerts_from_events(events)
    json_payload = []
    csv_rows = []
    for alert in alerts:
        json_payload.append(
            {
                "alert_id": alert.alert_id,
                "timestamp": alert.timestamp.isoformat(),
                "title": alert.title,
                "severity": alert.severity,
                "host": alert.host,
                "user": alert.user,
                "source": alert.source,
                "raw": alert.raw,
                "evidence_event_uids": alert.evidence_event_uids,
                "description": alert.description,
            }
        )
        csv_rows.append(
            {
                "alert_id": alert.alert_id,
                "time": alert.timestamp.isoformat(),
                "rule_name": alert.title,
                "severity": alert.severity,
                "hostname": alert.host,
                "user": alert.user,
                "description": alert.description,
                "evidence_event_uids": ",".join(alert.evidence_event_uids),
            }
        )
    (folder / "alerts.json").write_text(
        json.dumps(json_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    columns = [
        "alert_id",
        "time",
        "rule_name",
        "severity",
        "hostname",
        "user",
        "description",
        "evidence_event_uids",
    ]
    pd.DataFrame(csv_rows, columns=columns).to_csv(folder / "alerts.csv", index=False)


def prepare_one(scenario_id: str) -> None:
    meta = SCENARIO_SOURCES[scenario_id]
    raw_path = _find_raw_json(scenario_id)
    events = parse_logs_json(raw_path)
    if meta["kind"] == "benign":
        sampled = _sample_benign(events)
        construction = (
            "Fenêtre d'événements de fond extraite d'une capture OTRF, "
            "avant les indicateurs d'attaque. Le dépôt OTRF actuel n'expose "
            "pas de dossier benign dédié."
        )
    else:
        sampled = _sample_incident(events)
        construction = "Échantillon OTRF réel centré sur la fenêtre d'attaque."

    # Re-assign UIDs after sampling by rewriting through parser order.
    folder = SCENARIOS_DIR / scenario_id
    folder.mkdir(parents=True, exist_ok=True)
    _write_jsonl(folder / "logs.json", sampled)
    reparsed = parse_logs_json(folder / "logs.json", uid_prefix=scenario_id)
    _write_csv_logs(folder / "logs.csv", reparsed)
    _write_alerts(folder, reparsed)
    ground_truth = {
        "scenario_id": scenario_id,
        "title": meta["title"],
        "kind": meta["kind"],
        "expected_techniques": meta["expected_techniques"],
        "expected_min_priority": meta["expected_min_priority"],
        "n_events": len(reparsed),
        "source_url": meta["url"],
        "construction": construction,
        "label_incident": 1 if meta["kind"] == "incident" else 0,
    }
    (folder / "ground_truth.json").write_text(
        json.dumps(ground_truth, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"{scenario_id}: {len(reparsed)} événements préparés")


def main() -> None:
    ensure_directories()
    # benign uses the same zip as mimikatz; download once into each folder.
    for scenario_id in SCENARIO_SOURCES:
        prepare_one(scenario_id)


if __name__ == "__main__":
    main()
