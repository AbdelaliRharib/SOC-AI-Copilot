import pytest

from soc_copilot.config import RAG_QUERY_MAX_CHARS
from soc_copilot.detection import alerts_from_events
from soc_copilot.mitre.embeddings import EmbeddingError, embed_query
from soc_copilot.mitre.rag import build_rag_query, retrieve_techniques
from soc_copilot.parsers.detect import load_input
from soc_copilot.pipeline import load_scenario
from soc_copilot.triage.baseline import apply_baseline


def _psexec_alerts_and_events():
    filename, content, _ = load_scenario("incident_psexec", prefer="logs_json")
    _, events, alerts = load_input(filename, content, uid_prefix="incident_psexec")
    if events and not alerts:
        alerts = alerts_from_events(events)
    alerts = apply_baseline(alerts, events)
    return alerts, events


def test_psexec_rag_query_is_bounded_and_retrieval_succeeds():
    alerts, events = _psexec_alerts_and_events()
    query, _ = build_rag_query(alerts, events)
    assert 0 < len(query) <= RAG_QUERY_MAX_CHARS
    techniques = retrieve_techniques(alerts, events)
    assert techniques
    ids = {item.technique_id for item in techniques}
    assert ids & {"T1021.002", "T1021", "T1569.002", "T1003.001", "T1003"}


def test_embed_query_rejects_tfidf_fallback(monkeypatch):
    def _fail(_texts):
        raise EmbeddingError(
            "Embeddings Ollama indisponibles. Vérifiez que nomic-embed-text est chargé."
        )

    monkeypatch.setattr("soc_copilot.mitre.embeddings._ollama_embed", _fail)
    with pytest.raises(EmbeddingError, match="Embeddings Ollama indisponibles"):
        embed_query("x" * (RAG_QUERY_MAX_CHARS + 50))


def test_embed_query_uses_ollama_backend_only():
    vector, backend = embed_query("accès lsass psexec")
    assert backend == "ollama"
    assert vector.shape[1] == 768
