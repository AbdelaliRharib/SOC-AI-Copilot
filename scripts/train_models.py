"""Entraîne Random Forest et XGBoost sur le split train annoté uniquement."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_copilot.pipeline import maybe_train_from_scenarios
from soc_copilot.triage.labeled import class_counts, load_split_examples


def main() -> None:
    _alerts, _events, labels, _rows = load_split_examples("train")
    counts = class_counts(labels)
    print("Verification train:", json.dumps(counts, ensure_ascii=False))
    if counts != {"n": 64, "positifs": 46, "negatifs": 18}:
        raise SystemExit(f"Comptes train inattendus: {counts}")
    metrics = maybe_train_from_scenarios()
    print(json.dumps(metrics, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
