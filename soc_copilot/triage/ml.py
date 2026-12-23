"""Triage ML : Random Forest et XGBoost."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from soc_copilot.config import DATA_DIR, MODELS_DIR, ensure_directories
from soc_copilot.models import NormalizedAlert, NormalizedEvent, Priority
from soc_copilot.triage.baseline import score_to_priority
from soc_copilot.triage.features import FEATURE_COLUMNS, features_frame, matrix

RF_PATH = MODELS_DIR / "random_forest.joblib"
XGB_PATH = MODELS_DIR / "xgboost.joblib"
META_PATH = MODELS_DIR / "train_meta.json"
FROZEN_PATH = MODELS_DIR / "frozen.json"
LABELS_PATH = DATA_DIR / "ml" / "labels.csv"
SPLIT_PATH = DATA_DIR / "ml" / "split.json"


class FrozenModelError(RuntimeError):
    """Les modèles ML gelés ne correspondent plus aux hash attendus."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest().upper()


def frozen_manifest() -> dict | None:
    if not FROZEN_PATH.exists():
        return None
    return json.loads(FROZEN_PATH.read_text(encoding="utf-8"))


def models_are_frozen() -> bool:
    manifest = frozen_manifest()
    return bool(manifest and manifest.get("frozen"))


def verify_frozen_artifacts() -> dict[str, str]:
    """Vérifie les hash SHA256 des modèles, labels et split gelés."""
    expected = {
        "random_forest.joblib": RF_PATH,
        "xgboost.joblib": XGB_PATH,
        "labels.csv": LABELS_PATH,
        "split.json": SPLIT_PATH,
    }
    actual = {name: sha256_file(path) for name, path in expected.items() if path.exists()}
    manifest = frozen_manifest()
    if not manifest or not manifest.get("frozen"):
        return actual
    wanted = {key: str(value).upper() for key, value in (manifest.get("sha256") or {}).items()}
    mismatches = []
    for name, digest in wanted.items():
        got = actual.get(name)
        if got != digest:
            mismatches.append(f"{name}: attendu {digest}, obtenu {got}")
    if mismatches:
        raise FrozenModelError(
            "Les artefacts ML gelés ont changé. " + " | ".join(mismatches)
        )
    return actual


def refuse_if_frozen() -> None:
    if models_are_frozen():
        verify_frozen_artifacts()
        raise FrozenModelError(
            "Le ML est gelé. Réentraînement interdit. "
            "Les hash SHA256 des modèles, labels et split doivent rester inchangés."
        )


def _priority_from_proba(proba: float, baseline_priority: Priority | None) -> Priority:
    score = 0.15 + 0.8 * float(proba)
    ml_priority = score_to_priority(score)
    if baseline_priority == "critique" and ml_priority in {"basse", "info", "moyenne"}:
        return "haute"
    return ml_priority


def train_models(
    alerts: list[NormalizedAlert],
    events: list[NormalizedEvent],
    labels: list[int] | None = None,
) -> dict:
    """Entraîne RF et XGBoost sur le split train annoté. N'utilise pas le test."""
    ensure_directories()
    refuse_if_frozen()
    if labels is None:
        raise RuntimeError(
            "Les labels annotés sont obligatoires. N'utilisez pas weak_label pour entraîner."
        )
    frame = features_frame(alerts, events)
    y = np.array(labels, dtype=int)
    metrics: dict = {
        "n_samples": int(len(alerts)),
        "positifs": int((y == 1).sum()),
        "negatifs": int((y == 0).sum()),
        "positive_rate": 0.0,
        "trained_on": "labels.csv split=train",
    }
    if len(alerts) < 8 or len(set(y.tolist())) < 2:
        metrics["skipped"] = True
        return metrics

    x = matrix(frame)
    metrics["positive_rate"] = float(y.mean())
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    scale_pos_weight = float(n_neg) / float(n_pos)

    rf = RandomForestClassifier(
        n_estimators=120,
        max_depth=8,
        random_state=42,
        class_weight="balanced",
    )
    rf.fit(x, y)
    joblib.dump({"model": rf, "features": FEATURE_COLUMNS}, RF_PATH)
    metrics["rf_class_weight"] = "balanced"

    from xgboost import XGBClassifier

    xgb = XGBClassifier(
        n_estimators=120,
        max_depth=5,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        eval_metric="logloss",
        random_state=42,
        scale_pos_weight=scale_pos_weight,
    )
    xgb.fit(x, y)
    joblib.dump({"model": xgb, "features": FEATURE_COLUMNS}, XGB_PATH)
    metrics["xgb_scale_pos_weight"] = scale_pos_weight

    META_PATH.write_text(json_dumps(metrics), encoding="utf-8")
    return metrics


def json_dumps(payload: dict) -> str:
    import json

    return json.dumps(payload, ensure_ascii=False, indent=2)


def _load(path: Path):
    if not path.exists():
        return None
    verify_frozen_artifacts()
    payload = joblib.load(path)
    return payload.get("model")


def apply_ml(
    alerts: list[NormalizedAlert],
    events: list[NormalizedEvent],
    method: str = "random_forest",
) -> list[NormalizedAlert]:
    path = RF_PATH if method == "random_forest" else XGB_PATH
    model = _load(path)
    if model is None:
        from soc_copilot.triage.baseline import apply_baseline

        ranked = apply_baseline(alerts, events)
        for alert in ranked:
            alert.triage_method = f"{method}_fallback_baseline"
            alert.justification = (alert.justification or "") + " | modèle ML absent, baseline utilisée"
        return ranked

    if not alerts:
        return []
    frame = features_frame(alerts, events)
    x = matrix(frame)
    if hasattr(model, "predict_proba"):
        probas = model.predict_proba(x)[:, 1]
    else:
        probas = model.predict(x).astype(float)

    ranked: list[NormalizedAlert] = []
    for alert, proba in zip(alerts, probas, strict=False):
        clone = alert.model_copy()
        clone.score = round(float(proba), 4)
        clone.priority = _priority_from_proba(float(proba), clone.priority)
        clone.triage_method = method
        clone.justification = (
            f"probabilité incident={proba:.3f} via {method}; "
            f"sévérité source={alert.severity}"
        )
        ranked.append(clone)
    ranked.sort(key=lambda item: item.score or 0.0, reverse=True)
    return ranked
