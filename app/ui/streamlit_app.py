"""Interface Streamlit en français pour la soutenance SOC-AI Copilot."""

from __future__ import annotations

import json
from io import BytesIO

import httpx
import pandas as pd
import streamlit as st

from soc_copilot.config import API_URL, REPORTS_DIR, SCENARIO_SOURCES
from soc_copilot.parsers.common import decode_upload_bytes
from soc_copilot.parsers.detect import detect_input_kind
from soc_copilot.pipeline import (
    analyze_scenario,
    analyze_uploaded,
    apply_alert_decision,
    validate_report,
)
from soc_copilot.report.generator import LLM_SUMMARY_WARNING, export_pdf
from soc_copilot.report.llm import ollama_status
from soc_copilot.storage import load_run, save_run

st.set_page_config(page_title="SOC-AI Copilot", layout="wide")


def api_available() -> bool:
    try:
        response = httpx.get(f"{API_URL}/health", timeout=1.5)
        return response.status_code == 200
    except Exception:
        return False


def run_from_payload(payload: dict):
    from soc_copilot.models import AnalysisRun

    return AnalysisRun.model_validate(payload)


def analyze_via_api_or_local(scenario_id: str, prefer: str, method: str):
    if api_available():
        response = httpx.post(
            f"{API_URL}/analyze/scenario",
            json={
                "scenario_id": scenario_id,
                "prefer": prefer,
                "triage_method": method,
            },
            timeout=180.0,
        )
        response.raise_for_status()
        return run_from_payload(response.json())
    return analyze_scenario(scenario_id, prefer=prefer, triage_method=method)


KIND_LABELS = {
    "logs_json": "journaux JSON",
    "logs_csv": "journaux CSV",
    "alerts_json": "alertes JSON",
    "alerts_csv": "alertes CSV",
}


def api_error_detail(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if response is not None:
        try:
            payload = response.json()
            detail = payload.get("detail")
            if detail:
                return str(detail)
        except Exception:
            text = getattr(response, "text", "")
            if text:
                return text
    return str(exc)


def upload_via_api_or_local(
    filename: str,
    content: str,
    method: str,
    logs_filename: str | None = None,
    logs_content: str | None = None,
):
    if api_available():
        files = {"file": (filename, content.encode("utf-8"), "application/octet-stream")}
        if logs_filename and logs_content is not None:
            files["logs"] = (
                logs_filename,
                logs_content.encode("utf-8"),
                "application/octet-stream",
            )
        response = httpx.post(
            f"{API_URL}/analyze/upload",
            params={"triage_method": method},
            files=files,
            timeout=180.0,
        )
        response.raise_for_status()
        return run_from_payload(response.json())
    return analyze_uploaded(
        filename,
        content,
        logs_filename=logs_filename,
        logs_content=logs_content,
        triage_method=method,
    )


def persist_local(run) -> None:
    save_run(run)


PIPELINE_PAGES = [
    "Injection",
    "Triage",
    "Chronologie et preuves",
    "MITRE ATT&CK",
    "Validation humaine",
    "Rapport",
]


def go_to_page(page_name: str) -> None:
    st.session_state.pending_page = page_name


def render_pipeline_nav(current: str) -> None:
    if current not in PIPELINE_PAGES:
        return
    index = PIPELINE_PAGES.index(current)
    left, right = st.columns(2)
    if index > 0:
        previous_page = PIPELINE_PAGES[index - 1]
        if left.button("Étape précédente", key=f"prev-{current}"):
            go_to_page(previous_page)
            st.rerun()
    if index < len(PIPELINE_PAGES) - 1:
        next_page = PIPELINE_PAGES[index + 1]
        if right.button(f"Continuer vers {next_page}", key=f"next-{current}"):
            go_to_page(next_page)
            st.rerun()


def finish_page(current: str) -> None:
    st.divider()
    render_pipeline_nav(current)


st.title("SOC-AI Copilot")
st.caption(
    "Ingestion d'alertes, triage, MITRE ATT&CK, preuves citées et validation humaine."
)

if "run" not in st.session_state:
    st.session_state.run = None
if "nav_page" not in st.session_state:
    st.session_state.nav_page = "Injection"
if st.session_state.get("pending_page"):
    st.session_state.nav_page = st.session_state.pop("pending_page")

with st.sidebar:
    st.header("Paramètres")
    method = st.selectbox(
        "Méthode de triage",
        ["baseline", "random_forest", "xgboost"],
        format_func=lambda value: {
            "baseline": "Baseline (règles)",
            "random_forest": "Random Forest",
            "xgboost": "XGBoost",
        }[value],
    )
    prefer = st.selectbox(
        "Format des scénarios",
        ["logs_json", "logs_csv", "alerts_json", "alerts_csv"],
        format_func=lambda value: {
            "logs_json": "Journaux JSON",
            "logs_csv": "Journaux CSV",
            "alerts_json": "Alertes JSON",
            "alerts_csv": "Alertes CSV",
        }[value],
    )
    st.caption("Ce format s'applique uniquement aux 3 scénarios. L'upload détecte le format tout seul.")
    st.write("API :", "connectée" if api_available() else "mode local")
    ollama = ollama_status()
    if ollama["available"]:
        st.success(f"Ollama prêt ({ollama['model']})")
    else:
        st.error(ollama["detail"] or "Ollama obligatoire indisponible")
    page = st.radio(
        "Parcours",
        [
            "Injection",
            "Triage",
            "Chronologie et preuves",
            "MITRE ATT&CK",
            "Validation humaine",
            "Rapport",
            "Évaluation",
        ],
        key="nav_page",
    )

run = st.session_state.run

if page == "Injection":
    cols = st.columns(3)
    for index, (scenario_id, meta) in enumerate(SCENARIO_SOURCES.items()):
        with cols[index]:
            st.markdown(f"**{meta['title']}**")
            st.write("Type :", "incident" if meta["kind"] == "incident" else "activité bénigne")
            if st.button("Analyser", key=f"sc-{scenario_id}"):
                with st.spinner("Analyse en cours..."):
                    try:
                        st.session_state.run = analyze_via_api_or_local(
                            scenario_id, prefer, method
                        )
                        go_to_page("Triage")
                        st.rerun()
                    except Exception as exc:
                        st.error(api_error_detail(exc))
    st.divider()
    st.subheader("Charger un fichier JSON / CSV")
    st.caption(
        "Formats acceptés : journaux JSON/JSONL/CSV, ou alertes JSON/CSV. "
        "Exemples : `data/scenarios/benign_background/logs.json`, "
        "`data/scenarios/incident_mimikatz/logs.csv`."
    )
    uploaded = st.file_uploader(
        "Fichier à analyser",
        type=["json", "jsonl", "csv"],
        key="upload-main",
    )
    logs_uploaded = None
    detected_kind = None
    uploaded_content = None
    if uploaded:
        uploaded_content = decode_upload_bytes(uploaded.getvalue())
        try:
            detected_kind = detect_input_kind(uploaded.name, uploaded_content)
            st.write("Format détecté :", KIND_LABELS.get(detected_kind, detected_kind))
        except Exception as exc:
            st.error(f"Fichier illisible : {exc}")
            detected_kind = None
        if detected_kind and str(detected_kind).startswith("alerts"):
            st.info(
                "Pour rattacher les preuves, ajoutez aussi les journaux correspondants."
            )
            logs_uploaded = st.file_uploader(
                "Journaux associés (recommandé)",
                type=["json", "jsonl", "csv"],
                key="upload-logs",
            )
    if uploaded and detected_kind and st.button("Analyser le fichier"):
        logs_content = None
        logs_name = None
        if logs_uploaded:
            logs_content = decode_upload_bytes(logs_uploaded.getvalue())
            logs_name = logs_uploaded.name
        with st.spinner("Analyse du fichier..."):
            try:
                st.session_state.run = upload_via_api_or_local(
                    uploaded.name,
                    uploaded_content or "",
                    method,
                    logs_filename=logs_name,
                    logs_content=logs_content,
                )
                go_to_page("Triage")
                st.rerun()
            except Exception as exc:
                st.error(api_error_detail(exc))
    run = st.session_state.run
    if run:
        st.info(
            f"Analyse `{run.run_id}` | {len(run.events)} événements | "
            f"{len(run.alerts)} alertes | latence {run.latency_ms} ms"
        )
        finish_page("Injection")

elif page == "Évaluation":
    st.subheader("Évaluation et limites")
    path = REPORTS_DIR / "evaluation.json"
    if path.exists():
        payload = json.loads(path.read_text(encoding="utf-8"))
        st.json(payload)
    else:
        st.info("Lancez `python scripts/evaluate.py` pour produire les métriques.")
    st.markdown(
        """
- Sur 52 alertes de test, RF et XGBoost obtiennent un F1 de 0,94 contre 0,47 pour les règles. Ce résultat porte sur le triage d'un petit jeu, avec des features liées aux règles ; il ne mesure pas la détection en conditions réelles.
- Dépendance aux règles : les labels sont indépendants, mais les features ne le sont pas. Le ML filtre les alertes des règles, il ne détecte pas seul.
- Raccourci probable : `title_len` indique surtout quelle règle a déclenché.
- Contexte manquant : `taskmgr.exe` et `svchost.exe` accédant à LSASS peuvent donner le même vecteur (`L-00067`).
- Pistes, à valider sur de nouvelles données : processus source et `GrantedAccess`.
- RAG limité à MITRE ATT&CK Enterprise.
- Ollama est obligatoire pour le résumé GenAI local.
- Le scénario bénin est une fenêtre de bruit de fond OTRF.
- Pas de corrélation PCAP dans ce MVP.
        """
    )

elif not run:
    st.warning("Injectez d'abord un scénario ou un fichier.")

elif page == "Triage":
    st.subheader("File de triage")
    rows = [
        {
            "alerte": alert.alert_id,
            "priorité": alert.priority,
            "score": alert.score,
            "titre": alert.title,
            "hôte": alert.host,
            "statut": alert.status,
            "cluster": alert.cluster_id,
            "preuves": ", ".join(alert.evidence_event_uids),
        }
        for alert in run.alerts
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True)
    if run.clusters:
        st.markdown("**Regroupements**")
        for cluster in run.clusters:
            st.write(f"{cluster.cluster_id} — {cluster.summary}")
    finish_page("Triage")

elif page == "Chronologie et preuves":
    st.subheader("Chronologie")
    for step in run.timeline:
        st.markdown(
            f"**{step.timestamp}** · {step.host} · {step.title}  \n"
            f"Preuves : `{', '.join(step.event_uids) or 'aucune'}`  \n"
            f"{step.detail}"
        )
    st.subheader("Preuves retenues")
    events_by_uid = {event.event_uid: event for event in run.events}
    for item in run.evidence:
        event = events_by_uid.get(item.event_uid)
        with st.expander(f"{item.event_uid} · {item.summary}"):
            st.write(item.excerpt)
            if event:
                st.json(event.raw)
    finish_page("Chronologie et preuves")

elif page == "MITRE ATT&CK":
    st.subheader("Techniques retrouvées")
    if not run.techniques:
        st.write("Aucune technique.")
    for technique in run.techniques:
        st.markdown(
            f"**{technique.technique_id} — {technique.name}**  \n"
            f"Tactiques : {', '.join(technique.tactics) or 'n/a'} · score {technique.score:.3f}  \n"
            f"Preuves : {', '.join(technique.matched_event_uids[:10]) or 'n/a'}"
        )
        st.write(technique.description[:600])
    finish_page("MITRE ATT&CK")

elif page == "Validation humaine":
    st.subheader("Décision analyste")
    st.warning(LLM_SUMMARY_WARNING)
    st.caption(
        "La validation bloque le téléchargement, mais ne corrige pas le texte du résumé."
    )
    if not run.alerts:
        st.write("Aucune alerte à valider.")
    for alert in run.alerts:
        with st.expander(f"{alert.alert_id} · {alert.priority} · {alert.title}"):
            st.write(alert.justification)
            note = st.text_input("Note", key=f"note-{alert.alert_id}")
            c1, c2, c3 = st.columns(3)
            if c1.button("Confirmer", key=f"ok-{alert.alert_id}"):
                if api_available():
                    response = httpx.post(
                        f"{API_URL}/runs/{run.run_id}/alerts/{alert.alert_id}",
                        json={"status": "confirme", "note": note},
                        timeout=60.0,
                    )
                    st.session_state.run = run_from_payload(response.json())
                else:
                    st.session_state.run = apply_alert_decision(
                        run, alert.alert_id, "confirme", note
                    )
                st.rerun()
            if c2.button("Rétrograder", key=f"down-{alert.alert_id}"):
                if api_available():
                    response = httpx.post(
                        f"{API_URL}/runs/{run.run_id}/alerts/{alert.alert_id}",
                        json={"status": "retrograde", "note": note},
                        timeout=60.0,
                    )
                    st.session_state.run = run_from_payload(response.json())
                else:
                    st.session_state.run = apply_alert_decision(
                        run, alert.alert_id, "retrograde", note
                    )
                st.rerun()
            if c3.button("Rejeter", key=f"no-{alert.alert_id}"):
                if api_available():
                    response = httpx.post(
                        f"{API_URL}/runs/{run.run_id}/alerts/{alert.alert_id}",
                        json={"status": "rejete", "note": note},
                        timeout=60.0,
                    )
                    st.session_state.run = run_from_payload(response.json())
                else:
                    st.session_state.run = apply_alert_decision(
                        run, alert.alert_id, "rejete", note
                    )
                st.rerun()
    report_note = st.text_area("Note de validation du rapport")
    if st.button("Valider le rapport"):
        if api_available():
            response = httpx.post(
                f"{API_URL}/runs/{run.run_id}/report/validate",
                json={"note": report_note},
                timeout=30.0,
            )
            st.session_state.run = run_from_payload(response.json())
        else:
            st.session_state.run = validate_report(run, report_note)
        go_to_page("Rapport")
        st.rerun()
    finish_page("Validation humaine")

elif page == "Rapport":
    st.subheader("Rapport d'incident")
    if not run.report:
        st.write("Rapport indisponible.")
    else:
        st.write("Verdict :", run.report.verdict)
        st.warning(LLM_SUMMARY_WARNING)
        st.write("Contrôle automatique des citations :", run.report.citation_faithfulness)
        st.caption(
            "Ce score vérifie seulement les citations. Il ne mesure pas si les phrases sont vraies."
        )
        st.write("Validé :", "oui" if run.report.validated else "non")
        st.markdown(run.report.markdown)
        if not run.report.validated:
            st.warning(
                "Téléchargement bloqué : validez le rapport dans « Validation humaine »."
            )
        else:
            st.download_button(
                "Télécharger Markdown",
                run.report.markdown,
                file_name=f"{run.run_id}.md",
            )
            pdf_bytes = export_pdf(run.report.markdown)
            st.download_button(
                "Télécharger PDF",
                pdf_bytes,
                file_name=f"{run.run_id}.pdf",
                mime="application/pdf",
            )
            evidence_payload = json.dumps(
                [item.model_dump(mode="json") for item in run.evidence],
                ensure_ascii=False,
                indent=2,
            )
            st.download_button(
                "Télécharger les preuves JSON",
                evidence_payload,
                file_name=f"{run.run_id}-evidence.json",
            )
    finish_page("Rapport")
