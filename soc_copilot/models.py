"""Schémas internes uniques pour événements, alertes, preuves et rapports."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Priority = Literal["critique", "haute", "moyenne", "basse", "info"]
AlertStatus = Literal["nouveau", "confirme", "retrograde", "rejete"]
ScenarioKind = Literal["incident", "benign"]
InputKind = Literal["logs_json", "logs_csv", "alerts_json", "alerts_csv"]


class NormalizedEvent(BaseModel):
    event_uid: str
    timestamp: datetime
    host: str = "inconnu"
    user: str | None = None
    event_id: int | None = None
    channel: str | None = None
    process: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    target_image: str | None = None
    source_ip: str | None = None
    dest_ip: str | None = None
    message: str = ""
    raw: dict[str, Any] = Field(default_factory=dict)
    source_format: str = "unknown"


class NormalizedAlert(BaseModel):
    alert_id: str
    timestamp: datetime
    title: str
    severity: str = "moyenne"
    host: str = "inconnu"
    user: str | None = None
    source: str = "inconnu"
    description: str = ""
    evidence_event_uids: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)
    source_format: str = "unknown"
    priority: Priority | None = None
    score: float | None = None
    justification: str | None = None
    triage_method: str | None = None
    status: AlertStatus = "nouveau"
    analyst_note: str | None = None
    cluster_id: str | None = None


class EvidenceItem(BaseModel):
    event_uid: str
    timestamp: datetime
    host: str
    summary: str
    excerpt: str
    fields: dict[str, Any] = Field(default_factory=dict)


class TimelineStep(BaseModel):
    timestamp: datetime
    title: str
    host: str
    event_uids: list[str]
    detail: str


class MitreTechnique(BaseModel):
    technique_id: str
    name: str
    tactics: list[str] = Field(default_factory=list)
    description: str = ""
    detection: str = ""
    score: float = 0.0
    matched_event_uids: list[str] = Field(default_factory=list)


class Cluster(BaseModel):
    cluster_id: str
    host: str
    start: datetime
    end: datetime
    alert_ids: list[str]
    event_uids: list[str]
    summary: str


class CitationIssue(BaseModel):
    kind: str
    value: str
    detail: str


class IncidentReport(BaseModel):
    run_id: str
    scenario_id: str | None = None
    title: str
    generated_at: datetime
    summary: str
    verdict: str
    markdown: str
    cited_event_uids: list[str] = Field(default_factory=list)
    cited_techniques: list[str] = Field(default_factory=list)
    citation_issues: list[CitationIssue] = Field(default_factory=list)
    citation_faithfulness: float = 1.0
    used_llm: bool = False
    validated: bool = False
    validator_note: str | None = None
    inaccurate: bool = False


class AnalysisRun(BaseModel):
    run_id: str
    created_at: datetime
    source_name: str
    input_kind: InputKind
    scenario_id: str | None = None
    events: list[NormalizedEvent] = Field(default_factory=list)
    alerts: list[NormalizedAlert] = Field(default_factory=list)
    clusters: list[Cluster] = Field(default_factory=list)
    timeline: list[TimelineStep] = Field(default_factory=list)
    techniques: list[MitreTechnique] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    report: IncidentReport | None = None
    latency_ms: float | None = None
    triage_method: str = "baseline"
