"""
Sentence-BERT embedding utilities, shared by SSCKG and risk scoring modules.

Provides a cached singleton so the model is loaded only once per process.
"""

from __future__ import annotations
import logging
from functools import lru_cache
from typing import Optional

import numpy as np

logger = logging.getLogger(__name__)

_DEFAULT_MODEL = "all-MiniLM-L6-v2"


class SBERTEncoder:
    """
    Thin wrapper around SentenceTransformer with:
      - lazy loading (model loaded on first encode call)
      - L2 normalisation by default (unit vectors for cosine similarity)
      - batch encoding with progress bar for large corpora
    """

    def __init__(self, model_name: str = _DEFAULT_MODEL):
        self.model_name = model_name
        self._model = None

    def _load(self) -> None:
        try:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.model_name)
            logger.info("Loaded SBERT model: %s", self.model_name)
        except ImportError:
            raise RuntimeError(
                "sentence-transformers not installed. "
                "Run: pip install sentence-transformers"
            )

    def encode(
        self,
        texts: list[str] | str,
        normalize: bool = True,
        batch_size: int = 64,
        show_progress: bool = False,
    ) -> np.ndarray:
        """
        Encode one or more text strings.

        Returns
        -------
        (N, D) float32 numpy array (L2-normalised if normalize=True).
        """
        if self._model is None:
            self._load()

        if isinstance(texts, str):
            texts = [texts]

        embs = self._model.encode(
            texts,
            batch_size=batch_size,
            normalize_embeddings=normalize,
            show_progress_bar=show_progress,
            convert_to_numpy=True,
        )
        return embs.astype(np.float32)

    def cosine_similarity(self, a: np.ndarray, b: np.ndarray) -> float:
        """Scalar cosine similarity between two unit vectors."""
        a = a / (np.linalg.norm(a) + 1e-8)
        b = b / (np.linalg.norm(b) + 1e-8)
        return float(np.dot(a, b))

    def top_k_similar(
        self,
        query: str,
        corpus: list[str],
        k: int = 5,
    ) -> list[tuple[int, float]]:
        """
        Return indices and scores of the top-k most similar corpus entries.
        """
        q_emb = self.encode(query, normalize=True)[0]
        c_embs = self.encode(corpus, normalize=True)
        scores = c_embs @ q_emb
        top_k_idx = np.argsort(scores)[::-1][:k]
        return [(int(i), float(scores[i])) for i in top_k_idx]


# Module-level singleton
_encoder_instance: Optional[SBERTEncoder] = None


def get_encoder(model_name: str = _DEFAULT_MODEL) -> SBERTEncoder:
    global _encoder_instance
    if _encoder_instance is None or _encoder_instance.model_name != model_name:
        _encoder_instance = SBERTEncoder(model_name)
    return _encoder_instance
