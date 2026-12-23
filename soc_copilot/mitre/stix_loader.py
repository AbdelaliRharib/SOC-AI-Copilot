"""Chargement des techniques MITRE ATT&CK depuis le bundle STIX 2.1."""

from __future__ import annotations

import json
from pathlib import Path

from soc_copilot.config import MITRE_DIR
from soc_copilot.models import MitreTechnique

TECHNIQUES_PATH = MITRE_DIR / "techniques.json"
STIX_PATH = MITRE_DIR / "enterprise-attack.json"

FALLBACK_TECHNIQUES = [
    {
        "technique_id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "tactics": ["credential-access"],
        "description": (
            "Adversaries may attempt to access credential material stored in the "
            "process memory of the Local Security Authority Subsystem Service LSASS."
        ),
        "detection": "Monitor process access to lsass.exe and suspicious tools such as Mimikatz.",
    },
    {
        "technique_id": "T1003",
        "name": "OS Credential Dumping",
        "tactics": ["credential-access"],
        "description": "Adversaries may attempt to dump credentials to obtain account login information.",
        "detection": "Monitor for unexpected access to credential stores and LSASS.",
    },
    {
        "technique_id": "T1021.002",
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactics": ["lateral-movement"],
        "description": "Adversaries may use SMB and admin shares to interact with remote systems.",
        "detection": "Monitor ADMIN$ connections, service creation and PsExec-like activity.",
    },
    {
        "technique_id": "T1021",
        "name": "Remote Services",
        "tactics": ["lateral-movement"],
        "description": "Adversaries may use remote services to move laterally on a network.",
        "detection": "Monitor remote service creation and unusual authentications.",
    },
    {
        "technique_id": "T1569.002",
        "name": "System Services: Service Execution",
        "tactics": ["execution"],
        "description": "Adversaries may execute payloads by creating or starting Windows services.",
        "detection": "Monitor Event ID 7045 and 4697 for new service installation.",
    },
    {
        "technique_id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactics": ["execution"],
        "description": "Adversaries may use PowerShell to execute commands and payloads.",
        "detection": "Monitor encoded PowerShell, hidden windows and download cradles.",
    },
    {
        "technique_id": "T1055",
        "name": "Process Injection",
        "tactics": ["defense-evasion", "privilege-escalation"],
        "description": "Adversaries may inject code into processes to evade defenses.",
        "detection": "Monitor CreateRemoteThread and process access events.",
    },
]


def _external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return str(ref["external_id"])
    return None


def extract_techniques_from_stix(stix_path: Path) -> list[dict]:
    payload = json.loads(stix_path.read_text(encoding="utf-8"))
    objects = payload.get("objects") or payload.get("objects", [])
    if isinstance(payload, dict) and "objects" not in payload and payload.get("type") == "bundle":
        objects = payload.get("objects", [])
    techniques: list[dict] = []
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        technique_id = _external_id(obj)
        if not technique_id:
            continue
        tactics = []
        for phase in obj.get("kill_chain_phases") or []:
            if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name"):
                tactics.append(phase["phase_name"])
        techniques.append(
            {
                "technique_id": technique_id,
                "name": obj.get("name") or technique_id,
                "tactics": tactics,
                "description": (obj.get("description") or "")[:2000],
                "detection": (obj.get("x_mitre_detection") or "")[:1500],
            }
        )
    techniques.sort(key=lambda item: item["technique_id"])
    return techniques


def save_techniques(techniques: list[dict], path: Path = TECHNIQUES_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(techniques, ensure_ascii=False, indent=2), encoding="utf-8")


def load_techniques() -> list[MitreTechnique]:
    if TECHNIQUES_PATH.exists():
        raw = json.loads(TECHNIQUES_PATH.read_text(encoding="utf-8"))
    elif STIX_PATH.exists():
        raw = extract_techniques_from_stix(STIX_PATH)
        save_techniques(raw)
    else:
        raw = FALLBACK_TECHNIQUES
    return [MitreTechnique(**item) for item in raw]


def technique_document(technique: MitreTechnique) -> str:
    tactics = ", ".join(technique.tactics)
    return (
        f"{technique.technique_id} {technique.name}. "
        f"Tactiques: {tactics}. {technique.description} {technique.detection}"
    )
