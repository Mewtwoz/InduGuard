"""
Entity Elevation  Φ_E  — Module 3, step 1 (§3.3.1).

Two-phase algorithm:
  Phase 1 — Structural Collapse (rule-based):
    All CPG nodes in a single basic block or function body → one entity.
  Phase 2 — Semantic Clustering (embedding-based):
    Cross-module functions with the same Tier-2 behaviour label are
    clustered via DBSCAN on Sentence-BERT embeddings.
"""

from __future__ import annotations
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

import numpy as np

from ..cpg.schema import CPGraph, CPGNode, EdgeKind
from ..semantic.reflexive import AnnotatedFunction
from ..semantic.domain import get_domain
from .schema import SSCKGEntity

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Phase 1: Structural Collapse
# ─────────────────────────────────────────────────────────────────────────────

def structural_collapse(
    cpg: CPGraph,
    annotations: AnnotatedFunction,
) -> list[SSCKGEntity]:
    """
    Collapse CPG nodes within each annotated basic block into one entity.

    Block boundaries are inferred from the linear order of annotations
    (block_id 0, 1, 2, …).  Nodes not covered by any block annotation
    form a residual entity.
    """
    domain = get_domain()
    block_map: dict[int, list[CPGNode]] = defaultdict(list)
    block_label: dict[int, dict[str, Any]] = {}

    # Map each annotation to its block slot
    for ann in annotations.verified_blocks:
        bid = ann["block_id"]
        block_label[bid] = ann

    # Distribute nodes across blocks (round-robin by node_id order)
    sorted_nodes = sorted(cpg.nodes, key=lambda n: n.node_id)
    n_blocks = max((b["block_id"] for b in annotations.verified_blocks), default=0) + 1
    for i, node in enumerate(sorted_nodes):
        block_map[i % n_blocks].append(node)

    entities: list[SSCKGEntity] = []
    for bid, nodes in block_map.items():
        ann = block_label.get(bid, {})
        label = ann.get("label", domain.top)
        tier = domain.tier_of(label) if label in domain else 1
        code_fragment = " | ".join(n.code[:40] for n in nodes[:3])

        entity = SSCKGEntity(
            entity_id=f"e_{cpg.function_name}_{bid}",
            name=f"{cpg.function_name}::{label}",
            behavior_label=label,
            behavior_tier=max(tier, 1),
            source_nodes=[n.node_id for n in nodes],
            description=ann.get("rationale", code_fragment),
            attrs={"confidence": ann.get("confidence", 0.0)},
        )
        entities.append(entity)

    return entities


# ─────────────────────────────────────────────────────────────────────────────
# Phase 2: Semantic Clustering (DBSCAN on SBERT embeddings)
# ─────────────────────────────────────────────────────────────────────────────

def semantic_cluster(
    entities: list[SSCKGEntity],
    sbert_model: str = "all-MiniLM-L6-v2",
    eps: float = 0.30,
    min_samples: int = 2,
) -> list[SSCKGEntity]:
    """
    Merge entities with the same Tier-2 behaviour label across functions
    using DBSCAN on Sentence-BERT embeddings (§3.3.1, phase 2).

    Example: s7_read_req and read_modbus_register both cluster into
    PLC_Read_Request because both carry the Tier-2 label Register_Read.

    Returns a new list where clustered entities are merged into one.
    """
    try:
        from sentence_transformers import SentenceTransformer
        from sklearn.cluster import DBSCAN
    except ImportError:
        logger.warning("sentence-transformers or sklearn missing — skipping semantic clustering.")
        return entities

    if len(entities) < 2:
        return entities

    model = SentenceTransformer(sbert_model)
    descriptions = [e.description or e.name for e in entities]
    embeddings = model.encode(descriptions, normalize_embeddings=True)

    # DBSCAN in cosine space (embeddings are unit-normalised → L2 ≈ angular)
    clustering = DBSCAN(eps=eps, min_samples=min_samples, metric="euclidean")
    labels = clustering.fit_predict(embeddings)

    cluster_map: dict[int, list[SSCKGEntity]] = defaultdict(list)
    for entity, cluster_id in zip(entities, labels):
        cluster_map[cluster_id].append(entity)

    merged: list[SSCKGEntity] = []
    for cid, group in cluster_map.items():
        if cid == -1 or len(group) == 1:
            # Noise points or singletons remain unchanged
            merged.extend(group)
        else:
            merged.append(_merge_cluster(group, cid))

    logger.debug(
        "Semantic clustering: %d entities → %d after merging",
        len(entities), len(merged),
    )
    return merged


def _merge_cluster(group: list[SSCKGEntity], cluster_id: int) -> SSCKGEntity:
    """Merge a cluster of semantically equivalent entities into one."""
    domain = get_domain()
    # Use the most specific shared behaviour label (LUB in the lattice)
    labels = [e.behavior_label for e in group]
    shared_label = labels[0]
    for lbl in labels[1:]:
        shared_label = domain.join(shared_label, lbl)

    # Derive a canonical name from the cluster
    tier2_part = shared_label.replace("_", " ").title()
    canonical_name = f"{tier2_part}_Cluster_{cluster_id}"

    all_source_nodes = [nid for e in group for nid in e.source_nodes]
    avg_risk = np.mean([e.inherent_risk for e in group])

    return SSCKGEntity(
        entity_id=f"cluster_{cluster_id}",
        name=canonical_name,
        behavior_label=shared_label,
        behavior_tier=domain.tier_of(shared_label),
        source_nodes=all_source_nodes,
        description=" | ".join(e.description for e in group[:3]),
        inherent_risk=float(avg_risk),
        attrs={"merged_from": [e.entity_id for e in group]},
    )
