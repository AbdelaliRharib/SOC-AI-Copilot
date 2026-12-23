"""Index FAISS des techniques MITRE et retrieval à partir des preuves."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from soc_copilot.config import (
    DEFAULT_TOP_K_TECHNIQUES,
    MITRE_DIR,
    RAG_FIELD_MAX_CHARS,
    RAG_QUERY_MAX_CHARS,
)
from soc_copilot.mitre.embeddings import EmbeddingError, embed_query, embed_texts
from soc_copilot.mitre.stix_loader import load_techniques, technique_document
from soc_copilot.models import MitreTechnique, NormalizedAlert, NormalizedEvent

INDEX_PATH = MITRE_DIR / "faiss.index"
VECTORS_PATH = MITRE_DIR / "embeddings.npy"
META_PATH = MITRE_DIR / "index_meta.json"


class MitreIndex:
    def __init__(self) -> None:
        self.techniques: list[MitreTechnique] = []
        self.vectors: np.ndarray | None = None
        self.backend: str = "none"
        self._faiss = None

    def build(self) -> None:
        self.techniques = load_techniques()
        documents = [technique_document(item) for item in self.techniques]
        self.vectors, self.backend = embed_texts(documents, fit_tfidf=True)
        self._build_faiss()
        self.save()

    def _build_faiss(self) -> None:
        if self.vectors is None:
            return
        try:
            import faiss

            index = faiss.IndexFlatIP(self.vectors.shape[1])
            index.add(self.vectors.astype("float32"))
            self._faiss = index
        except Exception:
            self._faiss = None

    def save(self) -> None:
        MITRE_DIR.mkdir(parents=True, exist_ok=True)
        if self.vectors is not None:
            np.save(VECTORS_PATH, self.vectors)
        META_PATH.write_text(
            json.dumps(
                {
                    "backend": self.backend,
                    "n_techniques": len(self.techniques),
                    "ids": [item.technique_id for item in self.techniques],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        if self._faiss is not None:
            import faiss

            faiss.write_index(self._faiss, str(INDEX_PATH))

    def load(self) -> bool:
        if not VECTORS_PATH.exists() or not META_PATH.exists():
            return False
        self.techniques = load_techniques()
        self.vectors = np.load(VECTORS_PATH)
        meta = json.loads(META_PATH.read_text(encoding="utf-8"))
        self.backend = meta.get("backend", "unknown")
        if meta.get("n_techniques") != len(self.techniques):
            return False
        if self.vectors is None or len(self.vectors) != len(self.techniques):
            return False
        if INDEX_PATH.exists():
            try:
                import faiss

                self._faiss = faiss.read_index(str(INDEX_PATH))
            except Exception:
                self._faiss = None
        return True

    def search(self, query: str, top_k: int = DEFAULT_TOP_K_TECHNIQUES) -> list[MitreTechnique]:
        if self.vectors is None or not self.techniques:
            self.build()
        query_vec, backend = embed_query(query)
        if query_vec.shape[1] != self.vectors.shape[1]:
            raise EmbeddingError(
                "Dimension d'embedding incompatible avec l'index FAISS : "
                f"requête {query_vec.shape[1]} ({backend}) vs index {self.vectors.shape[1]} "
                f"({self.backend})."
            )
        k = min(top_k, len(self.techniques))
        if self._faiss is not None:
            if query_vec.shape[1] != self._faiss.d:
                raise EmbeddingError(
                    "Dimension d'embedding incompatible avec l'index FAISS : "
                    f"requête {query_vec.shape[1]} ({backend}) vs index {self._faiss.d} "
                    f"({self.backend})."
                )
            scores, indices = self._faiss.search(query_vec.astype("float32"), k)
            pairs = list(zip(indices[0].tolist(), scores[0].tolist(), strict=False))
        else:
            sims = (self.vectors @ query_vec[0]).astype(float)
            order = np.argsort(-sims)[:k]
            pairs = [(int(idx), float(sims[idx])) for idx in order]
        results: list[MitreTechnique] = []
        for idx, score in pairs:
            if idx < 0 or idx >= len(self.techniques):
                continue
            item = self.techniques[idx].model_copy()
            item.score = float(score)
            results.append(item)
        return results


_INDEX: MitreIndex | None = None


def load_or_build_index() -> MitreIndex:
    global _INDEX
    if _INDEX is not None:
        return _INDEX
    index = MitreIndex()
    if not index.load():
        index.build()
    _INDEX = index
    return index


KEYWORD_TECHNIQUES = {
    "lsass": ["T1003.001", "T1003"],
    "mimikatz": ["T1003.001", "T1003"],
    "sekurlsa": ["T1003.001"],
    "psexec": ["T1021.002", "T1569.002", "T1021"],
    "psexesvc": ["T1569.002", "T1021.002"],
    "7045": ["T1569.002"],
    "4697": ["T1569.002", "T1021.002"],
    "service was installed": ["T1569.002"],
    "powershell": ["T1059.001"],
    "-enc": ["T1059.001"],
}


def build_rag_query(
    alerts: list[NormalizedAlert], events: list[NormalizedEvent]
) -> tuple[str, list[str]]:
    events_by_uid = {event.event_uid: event for event in events}
    cited: list[str] = []
    query_parts: list[str] = []
    for alert in alerts:
        if alert.status == "rejete":
            continue
        if (alert.priority or alert.severity) in {"info", "basse"} and alert.score is not None:
            if (alert.score or 0) < 0.35:
                continue
        query_parts.append(alert.title)
        query_parts.append(alert.description)
        for uid in alert.evidence_event_uids:
            event = events_by_uid.get(uid)
            if not event:
                continue
            cited.append(uid)
            query_parts.extend(
                [
                    (event.process or "")[:RAG_FIELD_MAX_CHARS],
                    (event.command_line or "")[:RAG_FIELD_MAX_CHARS],
                    (event.target_image or "")[:RAG_FIELD_MAX_CHARS],
                    str(event.event_id or ""),
                    (event.message or "")[:RAG_FIELD_MAX_CHARS],
                ]
            )
    query = " ".join(part for part in query_parts if part).strip()
    if len(query) > RAG_QUERY_MAX_CHARS:
        query = query[:RAG_QUERY_MAX_CHARS]
    return query, cited


def retrieve_techniques(
    alerts: list[NormalizedAlert],
    events: list[NormalizedEvent],
    top_k: int = DEFAULT_TOP_K_TECHNIQUES,
) -> list[MitreTechnique]:
    query, cited = build_rag_query(alerts, events)
    if not query:
        return []

    index = load_or_build_index()
    retrieved = index.search(query, top_k=max(top_k, 8))

    blob = query.lower()
    boosted_ids: list[str] = []
    for keyword, ids in KEYWORD_TECHNIQUES.items():
        if keyword in blob:
            boosted_ids.extend(ids)

    by_id = {item.technique_id: item for item in index.techniques}
    merged: dict[str, MitreTechnique] = {}
    for technique_id in boosted_ids:
        base = by_id.get(technique_id)
        if not base:
            continue
        item = base.model_copy()
        item.score = max(item.score, 0.92)
        item.matched_event_uids = cited[:12]
        merged[technique_id] = item
    for item in retrieved:
        clone = item.model_copy()
        clone.matched_event_uids = cited[:12]
        if clone.technique_id in merged:
            merged[clone.technique_id].score = max(
                merged[clone.technique_id].score, clone.score
            )
        else:
            merged[clone.technique_id] = clone

    ranked = sorted(merged.values(), key=lambda item: item.score, reverse=True)
    return ranked[:top_k]
