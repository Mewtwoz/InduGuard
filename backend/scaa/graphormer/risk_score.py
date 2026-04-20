"""
Composite Risk Score  ρ_r(v)  computation (§3.4, Eq. 7-8).

Eq. 7 (PageRank-style diffusion):
    ρ_r(v) = β · ρ_inherent(v)
             + (1-β) · (1/|N(v)|) Σ_{u∈N(v)} w_vu · ρ_r(u)

Eq. 8 (inherent risk via SBERT ↔ CVE similarity):
    ρ_inherent(v) = max_{c∈CVE_ICS} cos(SBERT(desc(v)), SBERT(desc(c)))
"""

from __future__ import annotations
import logging
from typing import Optional

import numpy as np
import torch

from ..ssckg.schema import SSCKGraph, SSCKGEntity

logger = logging.getLogger(__name__)


class RiskScorer:
    """
    Computes and updates composite risk scores for all entities in an SSCKG,
    using learned Graphormer node embeddings.

    Parameters
    ----------
    beta          : damping factor (default 0.15, per PageRank convention)
    max_iter      : maximum power-iteration rounds
    convergence   : stop when max change < this threshold
    """

    def __init__(
        self,
        beta: float = 0.15,
        max_iter: int = 50,
        convergence: float = 1e-4,
    ):
        self.beta = beta
        self.max_iter = max_iter
        self.convergence = convergence

    def compute(
        self,
        ssckg: SSCKGraph,
        node_embeddings: torch.Tensor,    # (N, d) from Graphormer
        label_to_idx: dict[str, int],
    ) -> dict[str, float]:
        """
        Run Eq. 7 iterative diffusion.

        Returns
        -------
        dict mapping entity_id → composite risk score ρ_r(v)
        """
        entities = ssckg.entities
        n = len(entities)
        if n == 0:
            return {}

        # Build adjacency with edge weights
        eid_to_idx = {e.entity_id: i for i, e in enumerate(entities)}
        adj: dict[int, list[tuple[int, float]]] = {i: [] for i in range(n)}
        for rel in ssckg.relations:
            si = eid_to_idx.get(rel.src)
            di = eid_to_idx.get(rel.dst)
            if si is not None and di is not None and si != di:
                adj[si].append((di, rel.weight))
                adj[di].append((si, rel.weight))  # undirected diffusion

        # ρ_inherent initialised from entity.inherent_risk (pre-computed in transformer)
        rho = np.array([e.inherent_risk for e in entities], dtype=np.float64)

        # Power iteration (Eq. 7)
        for _ in range(self.max_iter):
            rho_new = np.zeros_like(rho)
            for i in range(n):
                neighbors = adj[i]
                if not neighbors:
                    rho_new[i] = rho[i]
                    continue
                total_w = sum(w for _, w in neighbors)
                neighbour_sum = sum(w * rho[j] for j, w in neighbors)
                rho_new[i] = (
                    self.beta * entities[i].inherent_risk
                    + (1 - self.beta) * (neighbour_sum / max(total_w, 1e-8))
                )
            delta = np.max(np.abs(rho_new - rho))
            rho = rho_new
            if delta < self.convergence:
                break

        # Write back to entities
        scores: dict[str, float] = {}
        for i, entity in enumerate(entities):
            entity.composite_risk = float(rho[i])
            scores[entity.entity_id] = float(rho[i])

        return scores

    @staticmethod
    def top_k_risky(
        ssckg: SSCKGraph, k: int = 10
    ) -> list[tuple[str, float]]:
        """Return the k entities with the highest composite risk scores."""
        scored = [(e.entity_id, e.composite_risk) for e in ssckg.entities]
        return sorted(scored, key=lambda x: x[1], reverse=True)[:k]


# ─────────────────────────────────────────────────────────────────────────────
# Inherent risk scorer using SBERT (Eq. 8)
# Can be called independently to pre-populate SSCKGEntity.inherent_risk
# ─────────────────────────────────────────────────────────────────────────────

class InherentRiskScorer:
    """
    Scores ρ_inherent(v) for each entity by comparing its Semantic Lifting
    description against the ICS CVE corpus via Sentence-BERT cosine similarity.
    """

    def __init__(
        self,
        sbert_model: str = "all-MiniLM-L6-v2",
        cve_corpus: Optional[list[dict]] = None,   # [{"id": "CVE-...", "desc": "..."}]
    ):
        self._sbert = None
        self.sbert_model_name = sbert_model
        self.cve_corpus = cve_corpus or []
        self._cve_embeddings: Optional[np.ndarray] = None
        self._cve_ids: list[str] = []

    def _load(self) -> None:
        from sentence_transformers import SentenceTransformer
        self._sbert = SentenceTransformer(self.sbert_model_name)
        if self.cve_corpus:
            descs = [c["desc"] for c in self.cve_corpus]
            self._cve_embeddings = self._sbert.encode(descs, normalize_embeddings=True)
            self._cve_ids = [c["id"] for c in self.cve_corpus]

    def score(self, entities: list[SSCKGEntity]) -> None:
        """Update entity.inherent_risk in-place (Eq. 8)."""
        if not self.cve_corpus:
            logger.debug("No CVE corpus loaded — inherent_risk stays at 0.")
            return
        if self._sbert is None:
            self._load()

        descs = [e.description or e.name for e in entities]
        v_embs = self._sbert.encode(descs, normalize_embeddings=True)  # (N, D)

        for i, entity in enumerate(entities):
            sims = self._cve_embeddings @ v_embs[i]   # (N_cve,)
            best = int(np.argmax(sims))
            entity.inherent_risk = float(sims[best])
            if sims[best] > 0.60 and self._cve_ids:
                entity.cve_matches = [self._cve_ids[best]]
