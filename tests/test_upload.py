from soc_copilot.config import SCENARIOS_DIR
from soc_copilot.parsers.common import decode_upload_bytes
from soc_copilot.parsers.detect import detect_input_kind, load_uploaded_inputs


def test_decode_upload_bytes_accepts_utf8_bom():
    assert decode_upload_bytes("hôte".encode("utf-8-sig")) == "hôte"


def test_upload_logs_json_from_scenario():
    path = SCENARIOS_DIR / "benign_background" / "logs.json"
    content = path.read_text(encoding="utf-8")
    assert detect_input_kind("logs.json", content) == "logs_json"
    kind, events, alerts = load_uploaded_inputs("logs.json", content)
    assert kind == "logs_json"
    assert events
    assert alerts == []


def test_upload_alerts_without_logs_has_no_events():
    alerts_path = SCENARIOS_DIR / "incident_mimikatz" / "alerts.json"
    content = alerts_path.read_text(encoding="utf-8")
    kind, events, alerts = load_uploaded_inputs("alerts.json", content)
    assert kind == "alerts_json"
    assert events == []
    assert alerts
    assert alerts[0].evidence_event_uids


def test_upload_alerts_with_logs_attaches_events():
    alerts_path = SCENARIOS_DIR / "incident_mimikatz" / "alerts.json"
    logs_path = SCENARIOS_DIR / "incident_mimikatz" / "logs.json"
    kind, events, alerts = load_uploaded_inputs(
        "alerts.json",
        alerts_path.read_text(encoding="utf-8"),
        logs_filename="logs.json",
        logs_content=logs_path.read_text(encoding="utf-8"),
    )
    assert kind == "alerts_json"
    assert events
    event_uids = {event.event_uid for event in events}
    cited = [uid for alert in alerts for uid in alert.evidence_event_uids]
    assert cited
    assert set(cited) <= event_uids


def test_upload_alerts_rejects_second_alerts_file():
    alerts_path = SCENARIOS_DIR / "incident_mimikatz" / "alerts.json"
    content = alerts_path.read_text(encoding="utf-8")
    try:
        load_uploaded_inputs(
            "alerts.json",
            content,
            logs_filename="alerts.json",
            logs_content=content,
        )
    except ValueError as exc:
        assert "journal" in str(exc)
    else:
        raise AssertionError("Un second fichier d'alertes doit être refusé.")
