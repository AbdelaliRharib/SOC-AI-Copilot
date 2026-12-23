from datetime import datetime, timezone

from soc_copilot.models import NormalizedAlert, NormalizedEvent
from soc_copilot.triage.baseline import apply_baseline


def test_baseline_ranks_lsass_higher_than_noise():
    events = [
        NormalizedEvent(
            event_uid="E-000001",
            timestamp=datetime(2020, 9, 18, 18, 29, tzinfo=timezone.utc),
            host="WS01",
            event_id=10,
            process="C:\\Windows\\System32\\mimikatz.exe",
            target_image="C:\\Windows\\System32\\lsass.exe",
            command_line="sekurlsa::logonpasswords",
            message="lsass access",
        ),
        NormalizedEvent(
            event_uid="E-000002",
            timestamp=datetime(2020, 9, 18, 18, 30, tzinfo=timezone.utc),
            host="WS01",
            event_id=1,
            process="C:\\Windows\\System32\\notepad.exe",
            command_line="notepad.exe",
            message="process created",
        ),
    ]
    alerts = [
        NormalizedAlert(
            alert_id="A-1",
            timestamp=events[0].timestamp,
            title="Accès LSASS",
            severity="critique",
            host="WS01",
            evidence_event_uids=["E-000001"],
        ),
        NormalizedAlert(
            alert_id="A-2",
            timestamp=events[1].timestamp,
            title="Processus standard",
            severity="info",
            host="WS01",
            evidence_event_uids=["E-000002"],
        ),
    ]
    ranked = apply_baseline(alerts, events)
    assert ranked[0].alert_id == "A-1"
    assert ranked[0].priority in {"critique", "haute"}
    assert (ranked[0].score or 0) > (ranked[1].score or 0)
