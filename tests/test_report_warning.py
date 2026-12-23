from datetime import datetime, timezone

from soc_copilot.models import AnalysisRun
from soc_copilot.report.generator import LLM_SUMMARY_WARNING, render_markdown


def test_report_markdown_shows_llm_unreliability_warning():
    run = AnalysisRun(
        run_id="warn01",
        created_at=datetime.now(timezone.utc),
        source_name="demo",
        input_kind="logs_json",
        triage_method="random_forest",
    )
    markdown = render_markdown(run, "Phrase de test.")
    assert LLM_SUMMARY_WARNING in markdown
    assert "Résumé LLM non fiable, à vérifier avec les preuves" in markdown
