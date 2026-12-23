"""Prépare le corpus ML sans fuite : catalogue, split par dataset, labels.csv vide."""

from __future__ import annotations

import csv
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_copilot.config import OTRF_BASE, ROOT as PROJECT_ROOT
from soc_copilot.detection import alerts_from_events
from soc_copilot.parsers.logs import parse_logs_csv, parse_logs_json

ML_DIR = PROJECT_ROOT / "data" / "ml"
RAW_ML_DIR = ML_DIR / "raw"
NORMAL_DIR = ML_DIR / "normal"
CORPUS_DIR = ML_DIR / "corpus"
LABELS_PATH = ML_DIR / "labels.csv"
CATALOG_PATH = ML_DIR / "catalog.json"
SPLIT_PATH = ML_DIR / "split.json"

DEMO_DATASET_IDS = {
    "empire_mimikatz_logonpasswords",
    "empire_psexec_dcerpc_tcp_svcctl",
}
DEMO_SCENARIO_IDS = {
    "incident_mimikatz",
    "incident_psexec",
    "benign_background",
}

# 16 datasets OTRF, distincts des 3 scénarios de démo.
OTRF_DATASETS = [
    {
        "dataset_id": "psh_lsass_memory_dump_comsvcs",
        "split": "train",
        "relative": "atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip",
        "tactic": "credential_access",
    },
    {
        "dataset_id": "empire_mimikatz_sam_access",
        "split": "train",
        "relative": "atomic/windows/credential_access/host/empire_mimikatz_sam_access.zip",
        "tactic": "credential_access",
    },
    {
        "dataset_id": "empire_shell_net_localgroup_administrators",
        "split": "train",
        "relative": "atomic/windows/discovery/host/empire_shell_net_localgroup_administrators.zip",
        "tactic": "discovery",
    },
    {
        "dataset_id": "cmd_seatbelt_group_user",
        "split": "train",
        "relative": "atomic/windows/discovery/host/cmd_seatbelt_group_user.zip",
        "tactic": "discovery",
    },
    {
        "dataset_id": "empire_launcher_vbs",
        "split": "train",
        "relative": "atomic/windows/execution/host/empire_launcher_vbs.zip",
        "tactic": "execution",
    },
    {
        "dataset_id": "psh_powershell_httplistener",
        "split": "train",
        "relative": "atomic/windows/execution/host/psh_powershell_httplistener.zip",
        "tactic": "execution",
    },
    {
        "dataset_id": "empire_persistence_registry_modification_run_keys_standard_user",
        "split": "train",
        "relative": (
            "atomic/windows/persistence/host/"
            "empire_persistence_registry_modification_run_keys_standard_user.zip"
        ),
        "tactic": "persistence",
    },
    {
        "dataset_id": "cmd_mshta_javascript_getobject_sct",
        "split": "train",
        "relative": "atomic/windows/defense_evasion/host/cmd_mshta_javascript_getobject_sct.zip",
        "tactic": "defense_evasion",
    },
    {
        "dataset_id": "empire_uac_shellapi_fodhelper",
        "split": "train",
        "relative": "atomic/windows/privilege_escalation/host/empire_uac_shellapi_fodhelper.zip",
        "tactic": "privilege_escalation",
    },
    {
        "dataset_id": "msf_record_mic",
        "split": "train",
        "relative": "atomic/windows/collection/host/msf_record_mic.zip",
        "tactic": "collection",
    },
    {
        "dataset_id": "rdp_interactive_taskmanager_lsass_dump",
        "split": "test",
        "relative": "atomic/windows/credential_access/host/rdp_interactive_taskmanager_lsass_dump.zip",
        "tactic": "credential_access",
    },
    {
        "dataset_id": "cmd_wevtutil_modify_security_eventlog_path",
        "split": "test",
        "relative": "atomic/windows/defense_evasion/host/cmd_wevtutil_modify_security_eventlog_path.zip",
        "tactic": "defense_evasion",
    },
    {
        "dataset_id": "covenant_dcom_registerxll",
        "split": "test",
        "relative": "atomic/windows/lateral_movement/host/covenant_dcom_registerxll.zip",
        "tactic": "lateral_movement",
    },
    {
        "dataset_id": "empire_smbexec_dcerpc_smb_svcctl",
        "split": "test",
        "relative": "atomic/windows/lateral_movement/host/empire_smbexec_dcerpc_smb_svcctl.zip",
        "tactic": "lateral_movement",
    },
    {
        "dataset_id": "covenant_psremoting_command",
        "split": "test",
        "relative": "atomic/windows/lateral_movement/host/covenant_psremoting_command.zip",
        "tactic": "lateral_movement",
    },
    {
        "dataset_id": "schtask_create",
        "split": "test",
        "relative": "atomic/windows/lateral_movement/host/schtask_create.zip",
        "tactic": "lateral_movement",
    },
]

NORMAL_DATASET = {
    "dataset_id": "nextron_win2022_evtx",
    "split": "test",
    "source_kind": "normal_activity",
    "url": (
        "https://github.com/NextronSystems/evtx-baseline/releases/download/"
        "v0.8.5/win2022-evtx.tgz"
    ),
    "description": (
        "Journaux EVTX goodware Windows Server 2022 : installation de logiciels "
        "et interaction utilisateur de base (NextronSystems/evtx-baseline)."
    ),
}

EVTX_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
NORMAL_CHANNELS = [
    "Microsoft-Windows-Sysmon%4Operational.evtx",
    "Security.evtx",
    "System.evtx",
    "Microsoft-Windows-PowerShell%4Operational.evtx",
    "Windows PowerShell.evtx",
    "Application.evtx",
]

LABEL_COLUMNS = [
    "row_id",
    "dataset_id",
    "split",
    "source_kind",
    "alert_id",
    "timestamp",
    "host",
    "user",
    "event_id",
    "process",
    "command_line",
    "target_image",
    "alert_title",
    "alert_severity",
    "rule_id",
    "evidence_event_uids",
    "label",
]


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _record_from_evtx_xml(xml_text: str) -> dict | None:
    root = ET.fromstring(xml_text)
    system = root.find("e:System", EVTX_NS)
    if system is None:
        return None
    record: dict = {}
    for child in list(system):
        name = _local(child.tag)
        if name == "EventID":
            record["EventID"] = (child.text or "").strip()
        elif name == "TimeCreated":
            record["UtcTime"] = child.attrib.get("SystemTime")
        elif name == "Computer":
            record["Hostname"] = (child.text or "").strip()
        elif name == "Channel":
            record["Channel"] = (child.text or "").strip()
        elif name == "Provider":
            record["Provider"] = child.attrib.get("Name")
    event_data = root.find("e:EventData", EVTX_NS)
    if event_data is not None:
        for data in list(event_data):
            key = data.attrib.get("Name") or _local(data.tag)
            if key:
                record[key] = (data.text or "").strip()
    user_data = root.find("e:UserData", EVTX_NS)
    if user_data is not None:
        for data in user_data.iter():
            if data is user_data:
                continue
            key = _local(data.tag)
            if key and data.text and key not in record:
                record[key] = data.text.strip()
    if "CommandLine" not in record and record.get("ProcessCommandLine"):
        record["CommandLine"] = record["ProcessCommandLine"]
    if "Image" not in record and record.get("NewProcessName"):
        record["Image"] = record["NewProcessName"]
    if "User" not in record:
        record["User"] = record.get("SubjectUserName") or record.get("TargetUserName")
    if "Message" not in record:
        extras = [
            str(record.get(key) or "")
            for key in ("Data", "CommandLine", "Image", "TargetImage", "ScriptBlockText")
        ]
        record["Message"] = " ".join(part for part in extras if part)[:2000]
    return record


def iter_evtx_records(path: Path):
    from Evtx.Evtx import Evtx

    with Evtx(str(path)) as log:
        for xml_record in log.records():
            record = _record_from_evtx_xml(xml_record.xml())
            if record is not None:
                yield record


def evtx_to_records(path: Path) -> list[dict]:
    return list(iter_evtx_records(path))


def convert_normal_source() -> Path:
    CORPUS_DIR.mkdir(parents=True, exist_ok=True)
    output = CORPUS_DIR / "nextron_win2022_evtx.jsonl"
    evtx_root = NORMAL_DIR / "win2022-evtx"
    counts = {}
    with output.open("w", encoding="utf-8") as handle:
        for channel in NORMAL_CHANNELS:
            path = evtx_root / channel
            if not path.exists():
                raise FileNotFoundError(path)
            n_records = 0
            for record in iter_evtx_records(path):
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
                n_records += 1
                if n_records % 20000 == 0:
                    print(f"{channel}: {n_records} événements convertis", flush=True)
            counts[channel] = n_records
            print(f"{channel}: {n_records} événements", flush=True)
    meta = {"output": str(output), "channel_counts": counts, "n_events": sum(counts.values())}
    (CORPUS_DIR / "nextron_win2022_evtx_meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return output


def find_otrf_json(dataset_id: str) -> Path:
    folder = RAW_ML_DIR / dataset_id
    preferred = folder / "logs.json"
    candidates = [preferred] if preferred.exists() else []
    candidates.extend(sorted(path for path in folder.glob("*.json") if path != preferred))
    last_error: Exception | None = None
    for path in candidates:
        try:
            with path.open("rb") as handle:
                handle.read(1)
            return path
        except OSError as exc:
            last_error = exc
    if last_error:
        raise last_error
    raise FileNotFoundError(f"Aucun JSON lisible pour {dataset_id} dans {folder}")


def dataset_log_path(dataset_id: str) -> Path:
    csv_path = CORPUS_DIR / f"{dataset_id}.csv"
    if csv_path.exists():
        return csv_path
    if dataset_id == NORMAL_DATASET["dataset_id"]:
        path = CORPUS_DIR / "nextron_win2022_evtx.jsonl"
        if not path.exists():
            convert_normal_source()
        return path
    return find_otrf_json(dataset_id)


def parse_dataset_logs(path: Path, dataset_id: str):
    if path.suffix.lower() == ".csv":
        return parse_logs_csv(path, uid_prefix=dataset_id)
    return parse_logs_json(path, uid_prefix=dataset_id)


def build_alert_rows() -> tuple[list[dict], list[dict]]:
    catalog_rows = []
    label_rows = []
    row_counter = 1

    datasets = []
    for item in OTRF_DATASETS:
        datasets.append(
            {
                **item,
                "source_kind": "otrf_attack",
                "url": f"{OTRF_BASE}/{item['relative']}",
            }
        )
    datasets.append(NORMAL_DATASET)

    for item in datasets:
        dataset_id = item["dataset_id"]
        if dataset_id in DEMO_DATASET_IDS:
            raise RuntimeError(f"Dataset de démo interdit dans le corpus ML: {dataset_id}")
        log_path = dataset_log_path(dataset_id)
        events = parse_dataset_logs(log_path, dataset_id)
        alerts = alerts_from_events(events)
        events_by_uid = {event.event_uid: event for event in events}
        catalog_rows.append(
            {
                "dataset_id": dataset_id,
                "split": item["split"],
                "source_kind": item["source_kind"],
                "url": item["url"],
                "log_path": str(log_path.relative_to(PROJECT_ROOT)).replace("\\", "/"),
                "n_events": len(events),
                "n_alerts": len(alerts),
                "tactic": item.get("tactic"),
            }
        )
        for alert in alerts:
            event = None
            for uid in alert.evidence_event_uids:
                if uid in events_by_uid:
                    event = events_by_uid[uid]
                    break
            raw = alert.raw or {}
            label_rows.append(
                {
                    "row_id": f"L-{row_counter:05d}",
                    "dataset_id": dataset_id,
                    "split": item["split"],
                    "source_kind": item["source_kind"],
                    "alert_id": alert.alert_id,
                    "timestamp": alert.timestamp.isoformat(),
                    "host": alert.host or "",
                    "user": alert.user or "",
                    "event_id": (event.event_id if event else raw.get("event_id")) or "",
                    "process": (event.process if event else raw.get("process")) or "",
                    "command_line": (event.command_line if event else raw.get("command_line"))
                    or "",
                    "target_image": (event.target_image if event else raw.get("target_image"))
                    or "",
                    "alert_title": alert.title,
                    "alert_severity": alert.severity,
                    "rule_id": raw.get("rule_id") or alert.source or "",
                    "evidence_event_uids": " ".join(alert.evidence_event_uids),
                    "label": "",
                }
            )
            row_counter += 1
    return catalog_rows, label_rows


def write_outputs(catalog_rows: list[dict], label_rows: list[dict]) -> None:
    ML_DIR.mkdir(parents=True, exist_ok=True)
    train_ids = [row["dataset_id"] for row in catalog_rows if row["split"] == "train"]
    test_ids = [row["dataset_id"] for row in catalog_rows if row["split"] == "test"]
    overlap = set(train_ids) & set(test_ids)
    if overlap:
        raise RuntimeError(f"Fuite de split: {sorted(overlap)}")
    if set(train_ids) & DEMO_DATASET_IDS or set(test_ids) & DEMO_DATASET_IDS:
        raise RuntimeError("Un dataset de démo est présent dans le corpus ML")

    catalog = {
        "demo_scenarios_excluded_from_ml": sorted(DEMO_SCENARIO_IDS),
        "demo_otrf_datasets_excluded_from_ml": sorted(DEMO_DATASET_IDS),
        "normal_activity_source": NORMAL_DATASET,
        "datasets": catalog_rows,
        "notes": [
            "Le split est fait par dataset, jamais par alerte.",
            "Les 3 scénarios de démo ne font pas partie du corpus ML.",
            "La colonne label de labels.csv est volontairement vide.",
        ],
    }
    split = {
        "strategy": "dataset",
        "train": train_ids,
        "test": test_ids,
        "excluded_demo_scenarios": sorted(DEMO_SCENARIO_IDS),
        "excluded_demo_datasets": sorted(DEMO_DATASET_IDS),
    }
    CATALOG_PATH.write_text(json.dumps(catalog, ensure_ascii=False, indent=2), encoding="utf-8")
    SPLIT_PATH.write_text(json.dumps(split, ensure_ascii=False, indent=2), encoding="utf-8")
    with LABELS_PATH.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=LABEL_COLUMNS)
        writer.writeheader()
        writer.writerows(label_rows)


def main() -> None:
    jsonl = CORPUS_DIR / "nextron_win2022_evtx.jsonl"
    if not jsonl.exists() or jsonl.stat().st_size == 0:
        convert_normal_source()
    catalog_rows, label_rows = build_alert_rows()
    write_outputs(catalog_rows, label_rows)
    empty_labels = sum(1 for row in label_rows if row["label"] == "")
    print(
        json.dumps(
            {
                "n_datasets": len(catalog_rows),
                "n_label_rows": len(label_rows),
                "empty_labels": empty_labels,
                "catalog": str(CATALOG_PATH),
                "split": str(SPLIT_PATH),
                "labels": str(LABELS_PATH),
                "per_dataset": [
                    {
                        "dataset_id": row["dataset_id"],
                        "split": row["split"],
                        "n_events": row["n_events"],
                        "n_alerts": row["n_alerts"],
                    }
                    for row in catalog_rows
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
