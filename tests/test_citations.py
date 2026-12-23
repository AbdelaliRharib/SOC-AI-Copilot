from datetime import datetime, timezone

from soc_copilot.models import MitreTechnique, NormalizedEvent
from soc_copilot.report.citations import validate_citations


def _event() -> NormalizedEvent:
    return NormalizedEvent(
        event_uid="E-000001",
        timestamp=datetime.now(timezone.utc),
        host="WS01",
        user="alice",
        source_ip="10.0.0.5",
        message="ok",
    )


def test_valid_citations():
    techniques = [MitreTechnique(technique_id="T1003.001", name="LSASS")]
    text = "Accès LSASS observé sur E-000001, technique T1003.001, IP 10.0.0.5."
    issues, faithfulness, events, techs = validate_citations(text, [_event()], techniques)
    assert issues == []
    assert faithfulness == 1.0
    assert events == ["E-000001"]
    assert techs == ["T1003.001"]


def test_prefixed_scenario_citation_is_accepted():
    event = _event()
    event.event_uid = "E-incident_mimikatz-000393"
    techniques = [MitreTechnique(technique_id="T1003.001", name="LSASS")]
    text = "Accès LSASS observé sur E-incident_mimikatz-000393, technique T1003.001."
    issues, faithfulness, events, techs = validate_citations(text, [event], techniques)
    assert issues == []
    assert faithfulness == 1.0
    assert events == ["E-incident_mimikatz-000393"]
    assert techs == ["T1003.001"]


def test_invented_citation_is_flagged():
    techniques = [MitreTechnique(technique_id="T1003.001", name="LSASS")]
    text = "Preuve inventée E-999999 et technique T9999 depuis 8.8.8.8."
    issues, faithfulness, _, _ = validate_citations(text, [_event()], techniques)
    kinds = {issue.kind for issue in issues}
    assert "event_uid" in kinds
    assert "technique" in kinds
    assert "ip" in kinds
    assert faithfulness < 1.0


def test_text_without_citation_is_not_fully_faithful():
    techniques = [MitreTechnique(technique_id="T1003.001", name="LSASS")]
    text = "Un incident a été détecté sur WS01."
    issues, faithfulness, events, techs = validate_citations(
        text, [_event()], techniques, require_event_citations=True
    )
    assert events == []
    assert techs == []
    assert faithfulness < 1.0
    assert any(issue.kind == "missing_event_citation" for issue in issues)


def test_title_without_citation_is_allowed():
    techniques = [MitreTechnique(technique_id="T1003.001", name="LSASS")]
    text = "Contexte\nAccès LSASS observé sur E-000001."
    issues, faithfulness, events, _ = validate_citations(
        text, [_event()], techniques, require_event_citations=True
    )
    assert issues == []
    assert faithfulness == 1.0
    assert events == ["E-000001"]
