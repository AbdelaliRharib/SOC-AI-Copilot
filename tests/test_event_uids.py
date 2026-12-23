from soc_copilot.config import SCENARIO_SOURCES
from soc_copilot.parsers.detect import load_input
from soc_copilot.pipeline import load_scenario
from soc_copilot.report.citations import validate_citations
from soc_copilot.models import MitreTechnique


def test_scenario_event_uids_are_unique_across_scenarios():
    seen: dict[str, str] = {}
    collisions = []
    for scenario_id in SCENARIO_SOURCES:
        filename, content, _ = load_scenario(scenario_id, prefer="logs_json")
        _, events, _ = load_input(filename, content, uid_prefix=scenario_id)
        assert events, f"Aucun événement pour {scenario_id}"
        for event in events:
            assert event.event_uid.startswith(f"E-{scenario_id}-")
            previous = seen.get(event.event_uid)
            if previous:
                collisions.append((event.event_uid, previous, scenario_id))
            seen[event.event_uid] = scenario_id
    assert collisions == []
    assert len(seen) == sum(
        len(load_input(*load_scenario(scenario_id, prefer="logs_json")[:2], uid_prefix=scenario_id)[1])
        for scenario_id in SCENARIO_SOURCES
    )


def test_alert_evidence_uids_match_prefixed_events():
    scenario_id = "incident_mimikatz"
    logs_name, logs_content, _ = load_scenario(scenario_id, prefer="logs_json")
    _, events, _ = load_input(logs_name, logs_content, uid_prefix=scenario_id)
    alerts_name, alerts_content, _ = load_scenario(scenario_id, prefer="alerts_csv")
    _, _, alerts = load_input(alerts_name, alerts_content, uid_prefix=scenario_id)
    event_uids = {event.event_uid for event in events}
    assert alerts
    for alert in alerts:
        assert alert.evidence_event_uids
        for uid in alert.evidence_event_uids:
            assert uid in event_uids
            assert uid.startswith(f"E-{scenario_id}-")


def test_prefixed_uid_citation_still_validates():
    scenario_id = "benign_background"
    filename, content, _ = load_scenario(scenario_id, prefer="logs_json")
    _, events, _ = load_input(filename, content, uid_prefix=scenario_id)
    cited = events[0].event_uid
    issues, faithfulness, found, _ = validate_citations(
        f"Événement de fond {cited} observé.",
        events,
        [MitreTechnique(technique_id="T1003.001", name="LSASS")],
    )
    assert cited in found
    assert issues == []
    assert faithfulness == 1.0
