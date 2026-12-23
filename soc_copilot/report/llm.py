"""Résumé extractif ou LLM Ollama, sans inventer de preuve."""

from __future__ import annotations

from soc_copilot.config import OLLAMA_EMBED_MODEL, OLLAMA_MODEL, OLLAMA_REQUIRED, OLLAMA_URL
from soc_copilot.models import MitreTechnique, NormalizedAlert, NormalizedEvent, TimelineStep


class OllamaRequiredError(RuntimeError):
    """Ollama est obligatoire pour la partie GenAI du copilote."""


def ollama_status() -> dict:
    status = {
        "available": False,
        "url": OLLAMA_URL,
        "model": OLLAMA_MODEL,
        "embed_model": OLLAMA_EMBED_MODEL,
        "models": [],
        "detail": "",
    }
    try:
        import httpx

        response = httpx.get(f"{OLLAMA_URL}/api/tags", timeout=2.0)
        if response.status_code != 200:
            status["detail"] = f"Ollama a répondu HTTP {response.status_code}."
            return status
        models = [
            item.get("name", "")
            for item in (response.json().get("models") or [])
            if item.get("name")
        ]
        status["models"] = models
        status["available"] = True
        has_llm = any(OLLAMA_MODEL in name for name in models)
        if not has_llm:
            status["available"] = False
            status["detail"] = (
                f"Ollama tourne, mais le modèle {OLLAMA_MODEL} est absent. "
                f"Lancez: ollama pull {OLLAMA_MODEL}"
            )
            return status
        status["detail"] = "Ollama est prêt."
        return status
    except Exception as exc:
        status["detail"] = (
            "Ollama est obligatoire et n'est pas joignable. "
            "Installez-le, puis lancez `ollama serve` et "
            f"`ollama pull {OLLAMA_MODEL}`. ({exc})"
        )
        return status


def ollama_available() -> bool:
    return bool(ollama_status()["available"])


def require_ollama() -> dict:
    status = ollama_status()
    if OLLAMA_REQUIRED and not status["available"]:
        raise OllamaRequiredError(status["detail"])
    return status


def extractive_summary(
    alerts: list[NormalizedAlert],
    events: list[NormalizedEvent],
    techniques: list[MitreTechnique],
    timeline: list[TimelineStep],
    scenario_kind: str | None = None,
) -> str:
    kept = [alert for alert in alerts if alert.status != "rejete"]
    high = [alert for alert in kept if (alert.priority or "") in {"critique", "haute"}]
    hosts = sorted({alert.host for alert in kept}) or sorted({event.host for event in events})
    lines = []
    if not high and (scenario_kind == "benign" or not kept):
        lines.append(
            "Aucune alerte de priorité haute ou critique n'a été retenue. "
            "Les journaux observés correspondent à une activité de fond."
        )
    else:
        lines.append(
            f"{len(kept)} alerte(s) retenue(s), dont {len(high)} de priorité haute ou critique, "
            f"sur {', '.join(hosts) or 'hôte inconnu'}."
        )
    if techniques:
        tech = ", ".join(f"{item.technique_id} ({item.name})" for item in techniques[:5])
        lines.append(f"Techniques MITRE ATT&CK retrouvées à partir des preuves : {tech}.")
    if timeline:
        first = timeline[0]
        last = timeline[-1]
        cited = ", ".join(first.event_uids[:3]) or "aucune"
        lines.append(
            f"La chronologie commence à {first.timestamp.isoformat()} "
            f"({first.title}, preuves {cited}) et se termine à {last.timestamp.isoformat()}."
        )
    evidence_uids = []
    for alert in high[:8]:
        evidence_uids.extend(alert.evidence_event_uids)
    if evidence_uids:
        lines.append("Preuves citées : " + ", ".join(dict.fromkeys(evidence_uids)) + ".")
    lines.append(
        "Ce résumé est extractif : chaque élément mentionné provient des alertes, "
        "événements ou techniques effectivement retrouvés."
    )
    return " ".join(lines)


def llm_summary(context: str) -> str | None:
    require_ollama()
    if not ollama_available():
        return None
    prompt = (
        "Tu es un analyste SOC. Rédige un résumé d'incident en français. "
        "Tu dois uniquement utiliser les faits présents dans le CONTEXTE. "
        "Chaque phrase factuelle doit citer au moins un identifiant d'événement au format E-000000 "
        "ou E-<scenario>-000000 présent dans le CONTEXTE. "
        "Une technique MITRE seule ne suffit pas. Les titres et formules peuvent rester sans citation. "
        "N'invente aucun hôte, utilisateur, IP, hash, "
        "commande, date ou identifiant. Si une information manque, dis qu'elle n'est pas observée.\n\n"
        f"CONTEXTE:\n{context}\n\nRésumé:"
    )
    try:
        import httpx

        response = httpx.post(
            f"{OLLAMA_URL}/api/generate",
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.1},
            },
            timeout=90.0,
        )
        if response.status_code != 200:
            return None
        text = (response.json().get("response") or "").strip()
        return text or None
    except Exception:
        return None
