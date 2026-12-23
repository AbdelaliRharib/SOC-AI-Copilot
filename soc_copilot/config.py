"""Chemins et paramètres d'exécution du copilote SOC."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
SCENARIOS_DIR = DATA_DIR / "scenarios"
MITRE_DIR = DATA_DIR / "mitre"
MODELS_DIR = DATA_DIR / "models"
RUNS_DIR = DATA_DIR / "runs"
REPORTS_DIR = ROOT / "reports"

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")
OLLAMA_EMBED_MODEL = os.getenv("OLLAMA_EMBED_MODEL", "nomic-embed-text")
OLLAMA_REQUIRED = os.getenv("OLLAMA_REQUIRED", "1") not in {"0", "false", "False"}
API_URL = os.getenv("SOC_API_URL", "http://127.0.0.1:8000")

CLUSTER_WINDOW_SECONDS = 300
DEFAULT_TOP_K_TECHNIQUES = 5
RAG_QUERY_MAX_CHARS = 4000
RAG_FIELD_MAX_CHARS = 240

PRIORITY_ORDER = ["critique", "haute", "moyenne", "basse", "info"]

OTRF_BASE = (
    "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets"
)
MITRE_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)

SCENARIO_SOURCES = {
    "incident_mimikatz": {
        "kind": "incident",
        "title": "Vol d'identifiants LSASS (Mimikatz)",
        "url": (
            f"{OTRF_BASE}/atomic/windows/credential_access/host/"
            "empire_mimikatz_logonpasswords.zip"
        ),
        "expected_techniques": ["T1003.001", "T1003"],
        "expected_min_priority": "haute",
    },
    "incident_psexec": {
        "kind": "incident",
        "title": "Mouvement latéral PsExec",
        "url": (
            f"{OTRF_BASE}/atomic/windows/lateral_movement/host/"
            "empire_psexec_dcerpc_tcp_svcctl.zip"
        ),
        "expected_techniques": ["T1021.002", "T1021", "T1569.002"],
        "expected_min_priority": "haute",
    },
    "benign_background": {
        "kind": "benign",
        "title": "Activité Windows de fond (contrôle négatif)",
        "url": (
            f"{OTRF_BASE}/atomic/windows/credential_access/host/"
            "empire_mimikatz_logonpasswords.zip"
        ),
        "expected_techniques": [],
        "expected_min_priority": "info",
    },
}


def ensure_directories() -> None:
    for path in (
        RAW_DIR,
        SCENARIOS_DIR,
        MITRE_DIR,
        MODELS_DIR,
        RUNS_DIR,
        REPORTS_DIR,
    ):
        path.mkdir(parents=True, exist_ok=True)
