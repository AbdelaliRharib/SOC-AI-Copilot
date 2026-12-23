"""Télécharge MITRE ATT&CK Enterprise STIX 2.1 et extrait les techniques."""

from __future__ import annotations

import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_copilot.config import MITRE_DIR, MITRE_STIX_URL, ensure_directories
from soc_copilot.mitre.stix_loader import (
    STIX_PATH,
    extract_techniques_from_stix,
    save_techniques,
)


def main() -> None:
    ensure_directories()
    print(f"Téléchargement de {MITRE_STIX_URL}")
    response = requests.get(MITRE_STIX_URL, timeout=300, stream=True)
    response.raise_for_status()
    with STIX_PATH.open("wb") as handle:
        for chunk in response.iter_content(chunk_size=1024 * 256):
            if chunk:
                handle.write(chunk)
    techniques = extract_techniques_from_stix(STIX_PATH)
    save_techniques(techniques)
    print(f"{len(techniques)} techniques enregistrées dans {MITRE_DIR / 'techniques.json'}")


if __name__ == "__main__":
    main()
