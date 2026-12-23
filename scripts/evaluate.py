"""Évalue le triage sur le split test annoté. Ne réentraîne jamais."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from soc_copilot.config import REPORTS_DIR, ensure_directories
from soc_copilot.triage.baseline import apply_baseline
from soc_copilot.triage.labeled import class_counts, load_split_examples
from soc_copilot.triage.ml import RF_PATH, XGB_PATH, apply_ml, verify_frozen_artifacts

PRIORITY_POSITIVE = {"critique", "haute"}
EXPECTED_TEST = {"n": 52, "positifs": 17, "negatifs": 35}


def precision_at_k(labels: list[int], scores: list[float], k: int) -> float:
    if not labels:
        return 0.0
    order = np.argsort(-np.asarray(scores), kind="mergesort")
    top = order[: min(k, len(order))]
    return float(np.mean([labels[idx] for idx in top])) if len(top) else 0.0


def binary_metrics(y_true: list[int], y_pred: list[int], scores: list[float]) -> dict:
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    return {
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "rappel": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "precision_at_5": precision_at_k(y_true, scores, 5),
        "precision_at_10": precision_at_k(y_true, scores, 10),
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "labels": [0, 1],
            "matrix": [[tn, fp], [fn, tp]],
        },
        "n": len(y_true),
        "n_positifs": int(sum(y_true)),
        "n_negatifs": int(len(y_true) - sum(y_true)),
    }


def predictions_from_alerts(alerts) -> tuple[list[int], list[float]]:
    y_pred = [1 if (alert.priority or "") in PRIORITY_POSITIVE else 0 for alert in alerts]
    scores = [float(alert.score or 0.0) for alert in alerts]
    return y_pred, scores


def nextron_false_positives(rows: list[dict], y_pred: list[int]) -> dict:
    details = []
    fp = 0
    n = 0
    for row, pred in zip(rows, y_pred, strict=True):
        if row["dataset_id"] != "nextron_win2022_evtx":
            continue
        n += 1
        is_fp = pred == 1
        if is_fp:
            fp += 1
        details.append(
            {
                "row_id": row["row_id"],
                "alert_id": row["alert_id"],
                "rule_id": row["rule_id"],
                "process": row["process"],
                "command_line": row["command_line"],
                "label": int(row["label"]),
                "predicted": pred,
                "false_positive": is_fp,
            }
        )
    return {"n_nextron": n, "faux_positifs": fp, "alertes": details}


def evaluate_rules(alerts, events, y_true, rows) -> dict:
    ranked = apply_baseline(alerts, events)
    by_id = {alert.alert_id: alert for alert in ranked}
    ordered = [by_id[alert.alert_id] for alert in alerts]
    y_pred, scores = predictions_from_alerts(ordered)
    result = binary_metrics(y_true, y_pred, scores)
    result["method"] = "regles"
    result["seuil"] = "priorite critique/haute"
    result["nextron"] = nextron_false_positives(rows, y_pred)
    return result


def evaluate_ml(method: str, alerts, events, y_true, rows) -> dict:
    ranked = apply_ml(alerts, events, method=method)
    by_id = {alert.alert_id: alert for alert in ranked}
    ordered = [by_id[alert.alert_id] for alert in alerts]
    y_pred, scores = predictions_from_alerts(ordered)
    result = binary_metrics(y_true, y_pred, scores)
    result["method"] = method
    result["seuil"] = "priorite critique/haute apres score ML"
    result["nextron"] = nextron_false_positives(rows, y_pred)
    return result


def evaluate_all_positive(y_true, rows) -> dict:
    y_pred = [1] * len(y_true)
    scores = [1.0] * len(y_true)
    result = binary_metrics(y_true, y_pred, scores)
    result["method"] = "tout_positif"
    result["seuil"] = "toujours positif"
    result["nextron"] = nextron_false_positives(rows, y_pred)
    return result


def main() -> None:
    ensure_directories()
    if not RF_PATH.exists() or not XGB_PATH.exists():
        raise SystemExit("Modèles absents. Lancez d'abord python scripts/train_models.py")
    hashes = verify_frozen_artifacts()
    print("Hash SHA256 modèles gelés:", json.dumps(hashes, ensure_ascii=False))

    alerts, events, y_true, rows = load_split_examples("test")
    counts = class_counts(y_true)
    print("Verification test:", json.dumps(counts, ensure_ascii=False))
    if counts != EXPECTED_TEST:
        raise SystemExit(f"Comptes test inattendus: {counts}")

    results = {
        "retrained": False,
        "split": "dataset",
        "test_counts": counts,
        "decision": "priorite critique ou haute = positif",
        "methods": [
            evaluate_rules(alerts, events, y_true, rows),
            evaluate_ml("random_forest", alerts, events, y_true, rows),
            evaluate_ml("xgboost", alerts, events, y_true, rows),
            evaluate_all_positive(y_true, rows),
        ],
    }
    output = REPORTS_DIR / "evaluation.json"
    output.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(results, ensure_ascii=False, indent=2))
    print(f"Évaluation écrite dans {output}")


if __name__ == "__main__":
    main()
