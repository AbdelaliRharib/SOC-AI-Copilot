from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.api.main import app
from soc_copilot.models import AnalysisRun, EvidenceItem, IncidentReport
from soc_copilot.pipeline import validate_report
from soc_copilot.storage import save_run


def _unvalidated_run(run_id: str = "testdownload01") -> AnalysisRun:
    report = IncidentReport(
        run_id=run_id,
        title="Rapport test",
        generated_at=datetime.now(timezone.utc),
        summary="Résumé de test",
        verdict="a_surveiller",
        markdown="# Rapport test\n",
        validated=False,
    )
    run = AnalysisRun(
        run_id=run_id,
        created_at=datetime.now(timezone.utc),
        source_name="test",
        input_kind="logs_json",
        report=report,
        evidence=[
            EvidenceItem(
                event_uid="E-000001",
                timestamp=datetime.now(timezone.utc),
                host="WS01",
                summary="EventID 1",
                excerpt="whoami",
            )
        ],
    )
    save_run(run)
    return run


def test_downloads_blocked_until_report_validated():
    run = _unvalidated_run()
    client = TestClient(app)

    blocked_md = client.get(f"/runs/{run.run_id}/report.md")
    blocked_pdf = client.get(f"/runs/{run.run_id}/report.pdf")
    blocked_evidence = client.get(f"/runs/{run.run_id}/evidence.json")
    assert blocked_md.status_code == 403
    assert blocked_pdf.status_code == 403
    assert blocked_evidence.status_code == 403
    assert "validé" in blocked_md.json()["detail"]

    validate_report(run, note="ok analyste")

    allowed_md = client.get(f"/runs/{run.run_id}/report.md")
    allowed_pdf = client.get(f"/runs/{run.run_id}/report.pdf")
    allowed_evidence = client.get(f"/runs/{run.run_id}/evidence.json")
    assert allowed_md.status_code == 200
    assert allowed_pdf.status_code == 200
    assert allowed_evidence.status_code == 200
    assert "Rapport test" in allowed_md.text
