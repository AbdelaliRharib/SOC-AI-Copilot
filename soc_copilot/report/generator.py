"""Génération du rapport Markdown/PDF avec citations vérifiables."""

from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

from soc_copilot.models import (
    AnalysisRun,
    EvidenceItem,
    IncidentReport,
    MitreTechnique,
    NormalizedAlert,
    NormalizedEvent,
)
from soc_copilot.report.citations import strip_invalid_citations, validate_citations
from soc_copilot.report.llm import (
    OllamaRequiredError,
    extractive_summary,
    llm_summary,
    require_ollama,
)

LLM_SUMMARY_WARNING = "Résumé LLM non fiable, à vérifier avec les preuves"


def build_evidence(
    alerts: list[NormalizedAlert], events: list[NormalizedEvent]
) -> list[EvidenceItem]:
    events_by_uid = {event.event_uid: event for event in events}
    items: list[EvidenceItem] = []
    seen: set[str] = set()
    for alert in alerts:
        if alert.status == "rejete":
            continue
        for uid in alert.evidence_event_uids:
            if uid in seen:
                continue
            event = events_by_uid.get(uid)
            if not event:
                continue
            seen.add(uid)
            excerpt = event.command_line or event.message or event.process or ""
            items.append(
                EvidenceItem(
                    event_uid=event.event_uid,
                    timestamp=event.timestamp,
                    host=event.host,
                    summary=(
                        f"EventID {event.event_id or 'n/a'} | "
                        f"{event.process or 'processus inconnu'}"
                    ),
                    excerpt=excerpt[:500],
                    fields={
                        "user": event.user,
                        "channel": event.channel,
                        "parent_process": event.parent_process,
                        "target_image": event.target_image,
                        "source_ip": event.source_ip,
                        "dest_ip": event.dest_ip,
                    },
                )
            )
    return items


def _context_block(run: AnalysisRun) -> str:
    lines = [
        f"Source: {run.source_name}",
        f"Nombre d'événements: {len(run.events)}",
        "Alertes:",
    ]
    for alert in run.alerts:
        if alert.status == "rejete":
            continue
        lines.append(
            f"- {alert.alert_id} [{alert.priority}] {alert.title} hôte={alert.host} "
            f"preuves={','.join(alert.evidence_event_uids)} score={alert.score}"
        )
    lines.append("Techniques:")
    for technique in run.techniques:
        lines.append(f"- {technique.technique_id} {technique.name}")
    lines.append("Chronologie:")
    for step in run.timeline[:20]:
        lines.append(
            f"- {step.timestamp.isoformat()} {step.title} preuves={','.join(step.event_uids)}"
        )
    lines.append("Extraits d'événements:")
    events_by_uid = {event.event_uid: event for event in run.events}
    for item in run.evidence[:20]:
        event = events_by_uid.get(item.event_uid)
        command = event.command_line if event else item.excerpt
        lines.append(f"- {item.event_uid} {item.host} {command}")
    return "\n".join(lines)


def _verdict(run: AnalysisRun) -> str:
    kept = [alert for alert in run.alerts if alert.status != "rejete"]
    high = [alert for alert in kept if (alert.priority or "") in {"critique", "haute"}]
    if high:
        return "incident_probable"
    if kept:
        return "a_surveiller"
    return "activite_benigne"


def render_markdown(run: AnalysisRun, summary: str) -> str:
    verdict = _verdict(run)
    lines = [
        f"# Rapport d'incident — {run.source_name}",
        "",
        f"- Identifiant d'analyse : `{run.run_id}`",
        f"- Généré le : {datetime.now(timezone.utc).isoformat()}",
        f"- Verdict proposé : **{verdict}**",
        f"- Méthode de triage : {run.triage_method}",
        "",
        "## Résumé",
        "",
        f"**{LLM_SUMMARY_WARNING}**",
        "",
        summary,
        "",
        "## Triage",
        "",
    ]
    if not run.alerts:
        lines.append("Aucune alerte générée.")
    for alert in run.alerts:
        lines.append(
            f"- `{alert.alert_id}` | {alert.priority} | score={alert.score} | "
            f"{alert.title} | statut={alert.status} | preuves: "
            f"{', '.join(alert.evidence_event_uids) or 'aucune'}"
        )
        if alert.justification:
            lines.append(f"  - Justification : {alert.justification}")
        if alert.analyst_note:
            lines.append(f"  - Note analyste : {alert.analyst_note}")
    lines.extend(["", "## Chronologie", ""])
    for step in run.timeline:
        lines.append(
            f"- {step.timestamp.isoformat()} | {step.host} | {step.title} | "
            f"preuves {', '.join(step.event_uids) or 'aucune'}"
        )
        if step.detail:
            lines.append(f"  - {step.detail}")
    lines.extend(["", "## Techniques MITRE ATT&CK", ""])
    if not run.techniques:
        lines.append("Aucune technique retenue.")
    for technique in run.techniques:
        lines.append(
            f"- `{technique.technique_id}` {technique.name} "
            f"(score={technique.score:.3f}) preuves: "
            f"{', '.join(technique.matched_event_uids[:8]) or 'n/a'}"
        )
    lines.extend(["", "## Preuves citées", ""])
    if not run.evidence:
        lines.append("Aucune preuve d'événement n'a été rattachée.")
    for item in run.evidence:
        lines.append(
            f"- `{item.event_uid}` | {item.timestamp.isoformat()} | {item.host} | {item.summary}"
        )
        if item.excerpt:
            lines.append(f"  - Extrait : `{item.excerpt}`")
    lines.extend(
        [
            "",
            "## Validation humaine",
            "",
            "Ce rapport doit être relu par un analyste. Les décisions de confirmation, "
            "rétrogradation ou rejet sont journalisées dans l'analyse.",
            "",
            "## Limites",
            "",
            "- Labels ML faibles dérivés de règles et métadonnées OTRF.",
            "- Retrieval limité à MITRE ATT&CK Enterprise.",
            "- Le résumé est produit par le LLM local Ollama.",
            f"- {LLM_SUMMARY_WARNING}.",
            "- La validation humaine bloque le téléchargement, mais ne corrige pas le texte à elle seule.",
        ]
    )
    return "\n".join(lines)


def build_report(run: AnalysisRun, scenario_kind: str | None = None) -> IncidentReport:
    require_ollama()
    run.evidence = build_evidence(run.alerts, run.events)
    extractive = extractive_summary(
        run.alerts, run.events, run.techniques, run.timeline, scenario_kind
    )
    llm_text = llm_summary(_context_block(run))
    if not llm_text:
        raise OllamaRequiredError(
            "Ollama n'a pas produit de résumé. Vérifiez que le modèle local répond."
        )
    issues, faithfulness, _, _ = validate_citations(
        llm_text,
        run.events,
        run.techniques,
        extra_allowed_techniques={item.technique_id for item in run.techniques},
        require_event_citations=True,
    )
    used_llm = True
    if not issues and faithfulness >= 0.99:
        summary = llm_text
    else:
        summary = strip_invalid_citations(llm_text, issues)
        missing = [
            issue.value
            for issue in issues
            if issue.kind == "missing_event_citation"
        ]
        if missing:
            summary += (
                " Phrases factuelles sans citation E- : " + " | ".join(missing) + "."
            )
        if any(issue.kind != "missing_event_citation" for issue in issues):
            summary += " Certaines citations non vérifiables ont été retirées."
        summary += " Contrôle extractif : " + extractive

    markdown = render_markdown(run, summary)
    issues, faithfulness, cited_events, cited_techniques = validate_citations(
        summary,
        run.events,
        run.techniques,
        extra_allowed_techniques={item.technique_id for item in run.techniques},
        require_event_citations=True,
    )
    markdown_issues, _, _, _ = validate_citations(
        markdown,
        run.events,
        run.techniques,
        extra_allowed_techniques={item.technique_id for item in run.techniques},
    )
    if markdown_issues:
        markdown = strip_invalid_citations(markdown, markdown_issues)
        markdown_issues, _, _, _ = validate_citations(
            markdown,
            run.events,
            run.techniques,
            extra_allowed_techniques={item.technique_id for item in run.techniques},
        )
    issues = issues + [
        issue for issue in markdown_issues if issue.kind != "missing_event_citation"
    ]

    verdict = _verdict(run)
    inaccurate = bool(issues) or faithfulness < 0.99 or (
        scenario_kind == "benign" and verdict == "incident_probable"
    )
    return IncidentReport(
        run_id=run.run_id,
        scenario_id=run.scenario_id,
        title=f"Rapport — {run.source_name}",
        generated_at=datetime.now(timezone.utc),
        summary=summary,
        verdict=verdict,
        markdown=markdown,
        cited_event_uids=sorted(set(cited_events)),
        cited_techniques=sorted(set(cited_techniques)),
        citation_issues=issues,
        citation_faithfulness=faithfulness,
        used_llm=used_llm,
        inaccurate=inaccurate,
    )


def export_pdf(markdown: str, output_path: Path | None = None) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, title="Rapport SOC-AI Copilot")
    styles = getSampleStyleSheet()
    story = []
    for raw_line in markdown.splitlines():
        line = raw_line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        if line.startswith("# "):
            story.append(Paragraph(line[2:], styles["Title"]))
        elif line.startswith("## "):
            story.append(Paragraph(line[3:], styles["Heading2"]))
        elif not line.strip():
            story.append(Spacer(1, 8))
        else:
            story.append(Paragraph(line, styles["BodyText"]))
        story.append(Spacer(1, 4))
    document.build(story)
    payload = buffer.getvalue()
    if output_path:
        output_path.write_bytes(payload)
    return payload
