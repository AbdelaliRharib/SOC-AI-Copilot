"""Embeddings locaux Ollama pour le RAG MITRE."""

from __future__ import annotations

import numpy as np
from sklearn.preprocessing import normalize

from soc_copilot.config import OLLAMA_EMBED_MODEL, OLLAMA_URL, RAG_QUERY_MAX_CHARS


class EmbeddingError(RuntimeError):
    """Les embeddings RAG n'ont pas pu être produits."""


def _ollama_embed(texts: list[str]) -> np.ndarray:
    try:
        import httpx

        vectors = []
        with httpx.Client(timeout=120.0) as client:
            for text in texts:
                prompt = (text or "")[:RAG_QUERY_MAX_CHARS]
                response = client.post(
                    f"{OLLAMA_URL}/api/embeddings",
                    json={"model": OLLAMA_EMBED_MODEL, "prompt": prompt},
                )
                if response.status_code != 200:
                    raise EmbeddingError(
                        "Embeddings Ollama indisponibles : "
                        f"HTTP {response.status_code} pour le modèle {OLLAMA_EMBED_MODEL}."
                    )
                embedding = response.json().get("embedding")
                if not embedding:
                    raise EmbeddingError(
                        "Embeddings Ollama indisponibles : "
                        f"réponse vide pour le modèle {OLLAMA_EMBED_MODEL}."
                    )
                vectors.append(embedding)
        array = np.asarray(vectors, dtype="float32")
        return normalize(array)
    except EmbeddingError:
        raise
    except Exception as exc:
        raise EmbeddingError(
            "Embeddings Ollama indisponibles. "
            f"Vérifiez que {OLLAMA_EMBED_MODEL} est chargé sur {OLLAMA_URL}. ({exc})"
        ) from exc


def embed_texts(texts: list[str], fit_tfidf: bool = False) -> tuple[np.ndarray, str]:
    del fit_tfidf
    vectors = _ollama_embed(texts)
    return vectors.astype("float32"), "ollama"


def embed_query(text: str) -> tuple[np.ndarray, str]:
    vectors = _ollama_embed([text])
    return vectors.astype("float32"), "ollama"
