"""
Surjective graph transformation  Φ: G_cpg → G_ssckg  (§3.3, Eq. 3).

Orchestrates both sub-steps:
  Φ_E  entity_elevation.py   — nodes collapse & cluster
  Φ_R  relation_extraction.py — edges → typed relations

Also computes  ρ_inherent(v)  via Sentence-BERT cosine similarity
against the ICS CVE corpus (Eq. 8).
"""

from __future__ import annotations
import logging
from pathlib import Path
from typing import Optional

from ..cpg.schema import CPGraph
from ..semantic.reflexive import AnnotatedFunction
from .schema import SSCKGraph, SSCKGEntity
from .entity_elevation import structural_collapse, semantic_cluster
from .relation_extraction import extract_relations

logger = logging.getLogger(__name__)


class SSCKGTransformer:
    """
    Transforms an annotated CPG into a compact SSCKG.

    Usage
    -----
    transformer = SSCKGTransformer.from_config(cfg)
    ssckg = transformer.transform(cpg, annotated_function)
    """

    def __init__(
        self,
        sbert_model: str = "all-MiniLM-L6-v2",
        dbscan_eps: float = 0.30,
        dbscan_min_samples: int = 2,
        relation_weights: Optional[dict] = None,
        nvd_cve_embeddings: Optional[dict] = None,   # cve_id → np.ndarray
    ):
        self.sbert_model = sbert_model
        self.dbscan_eps = dbscan_eps
        self.dbscan_min_samples = dbscan_min_samples
        self.relation_weights = relation_weights or {}
        self.nvd_cve_embeddings = nvd_cve_embeddings or {}
        self._sbert = None  # lazy-loaded

    @classmethod
    def from_config(cls, cfg: dict) -> "SSCKGTransformer":
        sc = cfg.get("ssckg", {})
        return cls(
            sbert_model=sc.get("sbert_model", "all-MiniLM-L6-v2"),
            dbscan_eps=sc.get("dbscan_eps", 0.30),
            dbscan_min_samples=sc.get("dbscan_min_samples", 2),
            relation_weights=sc.get("relation_weights", {}),
        )

    def transform(
        self,
        cpg: CPGraph,
        annotated: AnnotatedFunction,
        nvd_cve_set: Optional[set[str]] = None,
    ) -> SSCKGraph:
        """
        Full Φ transformation: annotated CPG → SSCKG.

        Steps
        -----
        1. Structural Collapse (Φ_E phase 1)
        2. Semantic Clustering  (Φ_E phase 2)
        3. Inherent Risk Scoring (Eq. 8)
        4. Relation Extraction  (Φ_R)
        """
        # Step 1: structural collapse → initial entity list
        entities = structural_collapse(cpg, annotated)

        # Step 2: semantic clustering across functions
        entities = semantic_cluster(
            entities,
            sbert_model=self.sbert_model,
            eps=self.dbscan_eps,
            min_samples=self.dbscan_min_samples,
        )

        # Step 3: inherent risk from SBERT ↔ CVE similarity (Eq. 8)
        if self.nvd_cve_embeddings:
            self._score_inherent_risk(entities)

        # Build entity registry and node→entity mapping
        entity_dict = {e.entity_id: e for e in entities}
        node_to_entity = self._build_node_map(entities)

        # Step 4: relation extraction
        relations = extract_relations(
            cpg=cpg,
            entity_map=node_to_entity,
            entities=entity_dict,
            nvd_cve_set=nvd_cve_set,
            relation_weights=self.relation_weights,
        )

        ssckg = SSCKGraph(
            binary_path=cpg.binary_path,
            entities=entities,
            relations=relations,
        )
        ssckg.build_index()

        logger.info(
            "Φ complete: CPG(%d nodes, %d edges) → SSCKG(%d entities, %d relations)",
            cpg.node_count, cpg.edge_count,
            ssckg.entity_count, ssckg.relation_count,
        )
        return ssckg

    # ── helpers ───────────────────────────────────────────────────────────────

    def _score_inherent_risk(self, entities: list[SSCKGEntity]) -> None:
        """
        Eq. 8:  ρ_inherent(v) = max_{c ∈ CVE_ICS} cos(SBERT(desc(v)), SBERT(desc(c)))
        """
        import numpy as np

        sbert = self._get_sbert()
        cve_ids = list(self.nvd_cve_embeddings.keys())
        cve_matrix = np.stack(list(self.nvd_cve_embeddings.values()))  # (N_cve, D)

        for entity in entities:
            if not entity.description:
                continue
            v_emb = sbert.encode(entity.description, normalize_embeddings=True)
            sims = cve_matrix @ v_emb                      # cosine (unit vectors)
            best_idx = int(np.argmax(sims))
            entity.inherent_risk = float(sims[best_idx])
            if sims[best_idx] > 0.60:
                entity.cve_matches.append(cve_ids[best_idx])

    def _get_sbert(self):
        if self._sbert is None:
            from sentence_transformers import SentenceTransformer
            self._sbert = SentenceTransformer(self.sbert_model)
        return self._sbert

    @staticmethod
    def _build_node_map(entities: list[SSCKGEntity]) -> dict[int, str]:
        mapping: dict[int, str] = {}
        for entity in entities:
            for nid in entity.source_nodes:
                mapping[nid] = entity.entity_id
        return mapping
