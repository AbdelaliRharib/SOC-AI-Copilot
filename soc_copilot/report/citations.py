"""Garde-fou : aucune preuve citée ne doit être inventée."""

from __future__ import annotations

import re

from soc_copilot.models import CitationIssue, MitreTechnique, NormalizedEvent

EVENT_RE = re.compile(r"\bE-(?:[A-Za-z0-9_]+-)?\d{6}\b")
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SENTENCE_SPLIT_RE = re.compile(r"(?<=[\.\!\?])\s+|\n+")
TITLE_OR_FORMULA = {
    "contexte",
    "événements clés",
    "evenements cles",
    "techniques utilisées",
    "techniques utilisees",
    "chronologie",
    "extraits d'événements",
    "extraits d'evenements",
    "conclusion",
    "analyse",
    "alertes",
    "résumé d'incident",
    "resume d'incident",
    "voici un résumé des événements observés",
    "voici un resume des evenements observes",
    "les techniques utilisées incluent",
    "les techniques utilisees incluent",
}


def allowed_entities(
    events: list[NormalizedEvent], techniques: list[MitreTechnique]
) -> dict[str, set[str]]:
    event_ids = {event.event_uid for event in events}
    hosts = {event.host for event in events if event.host}
    users = {event.user for event in events if event.user}
    ips = set()
    for event in events:
        if event.source_ip:
            ips.add(event.source_ip)
        if event.dest_ip:
            ips.add(event.dest_ip)
        for value in (event.raw or {}).values():
            if isinstance(value, str):
                ips.update(IPV4_RE.findall(value))
    technique_ids = {item.technique_id for item in techniques}
    return {
        "events": event_ids,
        "hosts": hosts,
        "users": {user for user in users if user},
        "ips": ips,
        "techniques": technique_ids,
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


def is_factual_sentence(sentence: str) -> bool:
    cleaned = sentence.strip().rstrip(":").strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    if lowered in TITLE_OR_FORMULA:
        return False
    if lowered.startswith("il est recommandé") or lowered.startswith("il est recommande"):
        return False
    if lowered.startswith("cependant, il est important") or lowered.startswith(
        "cependant, il est important"
    ):
        return False
    return True


def uncited_factual_sentences(text: str) -> list[str]:
    missing: list[str] = []
    for sentence in split_sentences(text):
        if is_factual_sentence(sentence) and not EVENT_RE.search(sentence):
            missing.append(sentence)
    return missing


def validate_citations(
    text: str,
    events: list[NormalizedEvent],
    techniques: list[MitreTechnique],
    extra_allowed_techniques: set[str] | None = None,
    require_event_citations: bool = False,
) -> tuple[list[CitationIssue], float, list[str], list[str]]:
    allowed = allowed_entities(events, techniques)
    if extra_allowed_techniques:
        allowed["techniques"].update(extra_allowed_techniques)

    cited_events = EVENT_RE.findall(text)
    cited_techniques = TECHNIQUE_RE.findall(text)
    cited_ips = IPV4_RE.findall(text)
    issues: list[CitationIssue] = []

    for uid in cited_events:
        if uid not in allowed["events"]:
            issues.append(
                CitationIssue(
                    kind="event_uid",
                    value=uid,
                    detail="Identifiant d'événement absent des journaux sources.",
                )
            )
    for technique_id in cited_techniques:
        if technique_id not in allowed["techniques"]:
            issues.append(
                CitationIssue(
                    kind="technique",
                    value=technique_id,
                    detail="Technique MITRE non présente dans les résultats de retrieval.",
                )
            )
    for ip in cited_ips:
        if allowed["ips"] and ip not in allowed["ips"]:
            issues.append(
                CitationIssue(
                    kind="ip",
                    value=ip,
                    detail="Adresse IP absente des preuves observées.",
                )
            )

    if require_event_citations:
        for sentence in uncited_factual_sentences(text):
            issues.append(
                CitationIssue(
                    kind="missing_event_citation",
                    value=sentence[:180],
                    detail="Phrase factuelle sans citation E-.",
                )
            )

    total = len(cited_events) + len(cited_techniques) + len(cited_ips)
    if total == 0 or (require_event_citations and not cited_events):
        faithfulness = 0.0
    else:
        denom = total + len(
            [issue for issue in issues if issue.kind == "missing_event_citation"]
        )
        faithfulness = max(0.0, 1.0 - (len(issues) / denom))
    return issues, faithfulness, cited_events, cited_techniques


def strip_invalid_citations(text: str, issues: list[CitationIssue]) -> str:
    cleaned = text
    for issue in issues:
        if issue.kind == "missing_event_citation":
            continue
        cleaned = cleaned.replace(issue.value, "[citation retirée]")
    return cleaned
