"""Télécharge MITRE + OTRF, prépare les scénarios, indexe et entraîne."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_copilot.mitre.rag import load_or_build_index
from soc_copilot.pipeline import maybe_train_from_scenarios
from scripts.download_mitre import main as download_mitre
from scripts.prepare_scenarios import main as prepare_scenarios


def main() -> None:
    try:
        download_mitre()
    except Exception as exc:
        print(f"MITRE STIX indisponible ({exc}). Techniques de secours utilisées.")
    prepare_scenarios()
    index = load_or_build_index()
    print(f"Index MITRE prêt ({index.backend}, {len(index.techniques)} techniques).")
    metrics = maybe_train_from_scenarios()
    print("Entraînement ML:", metrics)


if __name__ == "__main__":
    main()
