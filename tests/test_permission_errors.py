from pathlib import Path

from soc_copilot.config import SCENARIOS_DIR
from soc_copilot.pipeline import load_scenario


LOCKED_CANDIDATES = [
    SCENARIOS_DIR / "incident_mimikatz" / "logs.json",
    SCENARIOS_DIR / "incident_mimikatz" / "logs.jsonl",
    SCENARIOS_DIR / "incident_psexec" / "logs.json",
    SCENARIOS_DIR / "incident_psexec" / "logs.jsonl",
    SCENARIOS_DIR / "incident_psexec" / "alerts.json",
]


def test_csv_scenario_files_remain_readable():
    for scenario_id in ("incident_mimikatz", "incident_psexec", "benign_background"):
        csv_path = SCENARIOS_DIR / scenario_id / "logs.csv"
        content = csv_path.read_text(encoding="utf-8")
        assert "timestamp" in content.splitlines()[0]


def test_permission_error_on_locked_json_falls_back_to_csv_for_logs():
    locked = []
    for path in LOCKED_CANDIDATES:
        try:
            path.read_text(encoding="utf-8")
        except PermissionError:
            locked.append(path)
    # The cause is an external lock; this test records the current state
    # without changing antivirus settings.
    print("locked_json_files", [str(path) for path in locked])
    for scenario_id in ("incident_mimikatz", "incident_psexec"):
        json_path = SCENARIOS_DIR / scenario_id / "logs.json"
        filename, content, _ = load_scenario(scenario_id, prefer="logs_json")
        try:
            json_path.read_text(encoding="utf-8")
            assert filename in {"logs.json", "logs.jsonl", "logs.csv"}
        except PermissionError:
            assert filename == "logs.csv"
        assert content
