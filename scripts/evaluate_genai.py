"""Évaluation GenAI des 3 scénarios de démo. N'entraîne pas et ne touche pas au ML."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_copilot.config import API_URL, REPORTS_DIR, SCENARIO_SOURCES, ensure_directories
from soc_copilot.models import AnalysisRun, NormalizedEvent
from soc_copilot.pipeline import analyze_scenario
from soc_copilot.report.citations import EVENT_RE, TECHNIQUE_RE
from soc_copilot.report.llm import require_ollama
from soc_copilot.triage.ml import apply_ml, verify_frozen_artifacts

OUTPUT_DIR = REPORTS_DIR / "genai"
SENTENCE_SPLIT_RE = re.compile(r"(?<=[\.\!\?])\s+|\n+")
TRIAGE_METHOD = "random_forest"
ORIGINAL_CSV_NAMES = {
    "incident_mimikatz_phrases.csv",
    "incident_psexec_phrases.csv",
    "benign_background_phrases.csv",
}


def split_sentences(text: str) -> list[str]:
    sentences: list[str] = []
    for chunk in SENTENCE_SPLIT_RE.split(text or ""):
        sentence = chunk.strip()
        sentence = re.sub(r"^[\-\*\+]\s+", "", sentence)
        sentence = sentence.replace("**", "").strip()
        if sentence:
            sentences.append(sentence)
    return sentences


def event_proof_text(event: NormalizedEvent) -> str:
    raw = event.raw or {}
    parts = [
        event.event_uid,
        event.timestamp.isoformat(),
        f"hôte={event.host}",
        f"EventID={event.event_id if event.event_id is not None else 'n/a'}",
        f"processus={event.process or raw.get('Image') or raw.get('SourceImage') or 'n/a'}",
    ]
    source_image = raw.get("SourceImage") or event.process
    target_image = event.target_image or raw.get("TargetImage")
    granted = raw.get("GrantedAccess")
    if source_image:
        parts.append(f"SourceImage={source_image}")
    if target_image:
        parts.append(f"TargetImage={target_image}")
    if granted:
        parts.append(f"GrantedAccess={granted}")
    command = event.command_line or raw.get("CommandLine") or event.message
    if command:
        compact = " ".join(str(command).split())
        if len(compact) > 240:
            compact = compact[:240] + "…"
        parts.append(f"texte={compact}")
    return " | ".join(str(part) for part in parts if part)


def cited_proof_text(sentence: str, run: AnalysisRun) -> tuple[str, str]:
    events_by_uid = {event.event_uid: event for event in run.events}
    techniques_by_id = {item.technique_id: item for item in run.techniques}
    event_uids = list(dict.fromkeys(EVENT_RE.findall(sentence)))
    technique_ids = list(dict.fromkeys(TECHNIQUE_RE.findall(sentence)))
    citations = event_uids + technique_ids
    proofs: list[str] = []
    for uid in event_uids:
        event = events_by_uid.get(uid)
        if event is None:
            proofs.append(f"{uid} | preuve introuvable dans les journaux sources")
        else:
            proofs.append(event_proof_text(event))
    for technique_id in technique_ids:
        technique = techniques_by_id.get(technique_id)
        if technique is None:
            proofs.append(f"{technique_id} | technique absente du retrieval")
        else:
            proofs.append(f"{technique.technique_id} {technique.name}")
    return ",".join(citations), " || ".join(proofs)


def write_scenario_csv(run: AnalysisRun, path: Path) -> int:
    if not run.report:
        raise RuntimeError(f"Rapport absent pour {run.scenario_id}")
    rows = []
    for index, sentence in enumerate(split_sentences(run.report.summary), start=1):
        citations, proofs = cited_proof_text(sentence, run)
        rows.append(
            {
                "scenario_id": run.scenario_id or "",
                "run_id": run.run_id,
                "phrase_id": f"P-{index:03d}",
                "phrase": sentence,
                "citations": citations,
                "texte_preuves": proofs,
                "soutenue": "",
            }
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "scenario_id",
                "run_id",
                "phrase_id",
                "phrase",
                "citations",
                "texte_preuves",
                "soutenue",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def api_available() -> bool:
    try:
        response = httpx.get(f"{API_URL}/health", timeout=3.0)
        return response.status_code == 200
    except Exception:
        return False


def analyze_via_app(scenario_id: str) -> AnalysisRun:
    if api_available():
        response = httpx.post(
            f"{API_URL}/analyze/scenario",
            json={
                "scenario_id": scenario_id,
                "prefer": "logs_json",
                "triage_method": TRIAGE_METHOD,
            },
            timeout=300.0,
        )
        response.raise_for_status()
        return AnalysisRun.model_validate(response.json())
    return analyze_scenario(
        scenario_id, prefer="logs_json", triage_method=TRIAGE_METHOD
    )


def verify_app_loads_models() -> dict:
    hashes = verify_frozen_artifacts()
    print("Hash SHA256 locaux:", json.dumps(hashes, ensure_ascii=False, indent=2))
    apply_ml([], [], method="random_forest")
    apply_ml([], [], method="xgboost")
    print("Chargement local RF/XGBoost: ok")
    if not api_available():
        print("API indisponible: vérification limitée au chargement local.")
        return {"via": "local", "sha256": hashes}
    health = httpx.get(f"{API_URL}/health", timeout=5.0)
    health.raise_for_status()
    payload = health.json()
    ml = payload.get("ml") or {}
    print("Santé API:", json.dumps(payload, ensure_ascii=False, indent=2))
    api_hashes = {key: str(value).upper() for key, value in (ml.get("sha256") or {}).items()}
    if not ml.get("ok"):
        raise SystemExit(f"L'application refuse les modèles gelés: {ml.get('detail')}")
    for name in ("random_forest.joblib", "xgboost.joblib"):
        if api_hashes.get(name) != hashes.get(name):
            raise SystemExit(
                f"Hash API différent pour {name}: {api_hashes.get(name)} != {hashes.get(name)}"
            )
    return {"via": "api", "sha256": hashes, "health": payload}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Évaluation GenAI des scénarios de démo.")
    parser.add_argument(
        "--tag",
        default="",
        help="Sous-dossier de sortie. Obligatoire pour ne pas écraser les CSV annotés.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    ensure_directories()
    output_dir = OUTPUT_DIR / args.tag if args.tag else OUTPUT_DIR
    output_dir.mkdir(parents=True, exist_ok=True)
    status = require_ollama()
    print(f"Ollama: {status['detail']} modèle={status['model']}")
    load_info = verify_app_loads_models()

    scenarios = []
    for scenario_id, meta in SCENARIO_SOURCES.items():
        print(f"\n## {meta['title']} ({scenario_id})")
        run = analyze_via_app(scenario_id)
        csv_path = output_dir / f"{scenario_id}_phrases.csv"
        if csv_path.name in ORIGINAL_CSV_NAMES and csv_path.parent == OUTPUT_DIR:
            raise SystemExit(
                "Refus d'écraser les CSV annotés. Relancez avec --tag apres_correction."
            )
        n_sentences = write_scenario_csv(run, csv_path)
        verdict = run.report.verdict if run.report else None
        latency = run.latency_ms
        print(f"run_id={run.run_id}")
        print(f"verdict={verdict}")
        print(f"latence_ms={latency}")
        print(f"phrases={n_sentences}")
        print(f"csv={csv_path}")
        if run.report:
            print("Résumé:")
            print(run.report.summary)
        scenarios.append(
            {
                "scenario_id": scenario_id,
                "title": meta["title"],
                "run_id": run.run_id,
                "triage_method": run.triage_method,
                "verdict": verdict,
                "latency_ms": latency,
                "n_events": len(run.events),
                "n_alerts": len(run.alerts),
                "n_phrases": n_sentences,
                "csv": str(csv_path),
                "used_llm": bool(run.report.used_llm) if run.report else False,
                "citation_faithfulness": (
                    run.report.citation_faithfulness if run.report else None
                ),
                "citation_issues": (
                    [issue.model_dump() for issue in run.report.citation_issues]
                    if run.report
                    else []
                ),
                "summary": run.report.summary if run.report else "",
            }
        )

    hashes_after = verify_frozen_artifacts()
    result = {
        "retrained": False,
        "ml_frozen": True,
        "evaluation": args.tag or "courante",
        "triage_method": TRIAGE_METHOD,
        "model_load": load_info,
        "sha256_after": hashes_after,
        "scenarios": scenarios,
        "annotation": "Colonne soutenue vide: à remplir manuellement (1/0/NA).",
    }
    output = (
        REPORTS_DIR / f"genai_evaluation_{args.tag}.json"
        if args.tag
        else REPORTS_DIR / "genai_evaluation.json"
    )
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nÉvaluation GenAI écrite dans {output}")
    print("Hash SHA256 après exécution:", json.dumps(hashes_after, ensure_ascii=False))


if __name__ == "__main__":
    main()
