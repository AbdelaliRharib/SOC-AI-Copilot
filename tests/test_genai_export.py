import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.evaluate_genai import cited_proof_text, split_sentences
from soc_copilot.models import AnalysisRun, MitreTechnique, NormalizedEvent


def test_split_sentences_keeps_uncited_phrases():
    text = "**Contexte**\n\nActivité observée sur WS01. Preuve E-000001 pour LSASS."
    sentences = split_sentences(text)
    assert sentences == [
        "Contexte",
        "Activité observée sur WS01.",
        "Preuve E-000001 pour LSASS.",
    ]


def test_cited_proof_text_includes_event_fields():
    event = NormalizedEvent(
        event_uid="E-000001",
        timestamp=datetime(2020, 9, 22, 8, 38, 16, tzinfo=timezone.utc),
        host="WS01",
        event_id=10,
        process="taskmgr.exe",
        target_image="lsass.exe",
        raw={"GrantedAccess": "0x1fffff", "SourceImage": "taskmgr.exe"},
        message="access",
    )
    run = AnalysisRun(
        run_id="abc",
        created_at=datetime.now(timezone.utc),
        source_name="demo",
        input_kind="logs_json",
        events=[event],
        techniques=[MitreTechnique(technique_id="T1003.001", name="LSASS Memory")],
    )
    citations, proofs = cited_proof_text(
        "Dump LSASS via taskmgr.exe E-000001, technique T1003.001.",
        run,
    )
    assert "E-000001" in citations
    assert "T1003.001" in citations
    assert "GrantedAccess=0x1fffff" in proofs
    assert "taskmgr.exe" in proofs
