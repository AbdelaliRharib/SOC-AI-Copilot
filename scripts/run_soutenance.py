"""Parcours de soutenance : injecte les 3 scénarios et affiche triage, chronologie, preuves."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_copilot.config import SCENARIO_SOURCES
from soc_copilot.pipeline import analyze_scenario
from soc_copilot.report.llm import require_ollama
from soc_copilot.triage.ml import verify_frozen_artifacts


def main() -> None:
    print("=== Soutenance SOC-AI Copilot ===")
    hashes = verify_frozen_artifacts()
    print("ML gelé, hash SHA256:", hashes)
    status = require_ollama()
    print(f"Ollama: {status['detail']} modèle={status['model']}")
    for scenario_id, meta in SCENARIO_SOURCES.items():
        print(f"\n## {meta['title']} ({scenario_id})")
        run = analyze_scenario(scenario_id, prefer="logs_json", triage_method="baseline")
        print(f"Analyse {run.run_id} | latence {run.latency_ms} ms | alertes {len(run.alerts)}")
        print("Triage:")
        for alert in run.alerts[:8]:
            print(
                f"  - {alert.alert_id} [{alert.priority}] {alert.title} "
                f"preuves={','.join(alert.evidence_event_uids)}"
            )
        print("Chronologie:")
        for step in run.timeline[:8]:
            print(f"  - {step.timestamp} {step.title} {step.event_uids}")
        print("Techniques:")
        for technique in run.techniques:
            print(f"  - {technique.technique_id} {technique.name}")
        if run.report:
            print("Verdict:", run.report.verdict)
            print("Fidélité citations:", run.report.citation_faithfulness)
            print("Résumé:", run.report.summary[:400])


if __name__ == "__main__":
    main()
