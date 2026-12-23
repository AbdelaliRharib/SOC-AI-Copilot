from soc_copilot.config import SCENARIOS_DIR
from soc_copilot.parsers.detect import detect_input_kind, load_input
from soc_copilot.pipeline import load_scenario


def test_benign_empty_alerts_json_is_recognized():
    path = SCENARIOS_DIR / "benign_background" / "alerts.json"
    content = path.read_text(encoding="utf-8")
    assert content.strip() == "[]"
    assert detect_input_kind("alerts.json", content) == "alerts_json"
    kind, events, alerts = load_input("alerts.json", content)
    assert kind == "alerts_json"
    assert events == []
    assert alerts == []
    filename, loaded, _ = load_scenario("benign_background", prefer="alerts_json")
    assert filename == "alerts.json"
    kind, events, alerts = load_input(filename, loaded)
    assert kind == "alerts_json"
    assert alerts == []
