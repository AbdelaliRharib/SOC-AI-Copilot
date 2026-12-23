from soc_copilot.parsers.alerts import parse_alerts_csv, parse_alerts_json
from soc_copilot.parsers.detect import detect_input_kind, load_input
from soc_copilot.parsers.logs import parse_logs_csv, parse_logs_json


LOG_JSON = """{"Hostname":"WS01","EventTime":"2020-09-18T18:29:36Z","EventID":10,"Channel":"Microsoft-Windows-Sysmon/Operational","Image":"C:\\\\Windows\\\\System32\\\\lsass.exe","TargetImage":"C:\\\\Windows\\\\System32\\\\lsass.exe","CommandLine":"","Message":"Process accessed"}
{"Hostname":"WS01","EventTime":"2020-09-18T18:29:40Z","EventID":1,"Channel":"Microsoft-Windows-Sysmon/Operational","Image":"C:\\\\Windows\\\\System32\\\\cmd.exe","CommandLine":"whoami","Message":"Process created"}
"""

LOG_CSV = """timestamp,host,user,event_id,process,command_line,message
2020-09-18T18:29:36Z,WS01,alice,10,C:\\\\Windows\\\\System32\\\\lsass.exe,,access
"""

ALERTS_JSON = """[
  {"alert_id":"A-1","timestamp":"2020-09-18T18:29:36Z","title":"LSASS access","severity":"critique","host":"WS01","source":"siem","raw":{"k":"v"}}
]
"""

ALERTS_CSV = """alert_id,time,rule_name,severity,hostname,user,description
A-9,2020-09-18T18:29:36Z,Suspicious service,haute,WS01,alice,service created
"""


def test_parse_logs_json():
    events = parse_logs_json(LOG_JSON)
    assert len(events) == 2
    assert events[0].host == "WS01"
    assert events[0].event_id == 10
    assert events[0].event_uid.startswith("E-")
    prefixed = parse_logs_json(LOG_JSON, uid_prefix="incident_mimikatz")
    assert prefixed[0].event_uid == "E-incident_mimikatz-000001"


def test_parse_logs_csv():
    events = parse_logs_csv(LOG_CSV)
    assert len(events) == 1
    assert events[0].event_id == 10


def test_parse_alerts_json_and_csv():
    json_alerts = parse_alerts_json(ALERTS_JSON)
    csv_alerts = parse_alerts_csv(ALERTS_CSV)
    assert json_alerts[0].alert_id == "A-1"
    assert csv_alerts[0].title == "Suspicious service"
    assert csv_alerts[0].host == "WS01"


def test_detect_input_kinds():
    assert detect_input_kind("logs.jsonl", LOG_JSON) == "logs_json"
    assert detect_input_kind("logs.csv", LOG_CSV) == "logs_csv"
    assert detect_input_kind("alerts.json", ALERTS_JSON) == "alerts_json"
    assert detect_input_kind("alerts.csv", ALERTS_CSV) == "alerts_csv"
    kind, events, alerts = load_input("alerts.csv", ALERTS_CSV)
    assert kind == "alerts_csv"
    assert not events
    assert alerts


def test_empty_alerts_json_is_detected_as_alerts():
    assert detect_input_kind("alerts.json", "[]") == "alerts_json"
    assert detect_input_kind("alerts.json", "[]\n") == "alerts_json"
    kind, events, alerts = load_input("alerts.json", "[]")
    assert kind == "alerts_json"
    assert events == []
    assert alerts == []
