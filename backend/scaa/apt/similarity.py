"""
APT Similarity Metric (§3.5.2, Eq. 9).

Asymmetric average-best-match cosine similarity:

    Sim(G_target, G_apt) =
        (1 / |V_apt|) Σ_{v ∈ V_apt}  max_{u ∈ V_target} cos(z_u, z_v)

Design rationale (from paper):
  - Asymmetric: every node in the fingerprint must match *something* in
    the target, but the target may have extra benign code.
  - Operates on Graphormer embeddings, not raw structure
    → robust against code obfuscation.
  - Complexity: O(|V_apt| · |V_target|) — tractable at entity-level SSCKG.
"""

from __future__ import annotations
from dataclasses import dataclass

import numpy as np


@dataclass
class SimilarityResult:
    apt_id: str
    family: str
    similarity: float
    matched_pairs: list[tuple[int, int, float]]  # (apt_idx, target_idx, cosine)
    num_apt_entities: int
    num_target_entities: int


def compute_similarity(
    target_embeddings: np.ndarray,   # (N_target, D)  z_u
    apt_embeddings: np.ndarray,      # (N_apt, D)      z_v
    normalize: bool = True,
) -> float:
    """
    Compute Eq. 9 similarity score.

    Parameters
    ----------
    target_embeddings : node embeddings from the target binary's SSCKG
    apt_embeddings    : node embeddings from the APT fingerprint subgraph
    normalize         : if True, L2-normalise both matrices first

    Returns
    -------
    Scalar similarity score in [0, 1]
    """
    if apt_embeddings.shape[0] == 0 or target_embeddings.shape[0] == 0:
        return 0.0

    if normalize:
        apt_norms = np.linalg.norm(apt_embeddings, axis=1, keepdims=True)
        tgt_norms = np.linalg.norm(target_embeddings, axis=1, keepdims=True)
        apt_embeddings  = apt_embeddings  / np.maximum(apt_norms,  1e-8)
        target_embeddings = target_embeddings / np.maximum(tgt_norms, 1e-8)

    # (N_apt, N_target) cosine similarity matrix
    sim_matrix = apt_embeddings @ target_embeddings.T

    # For each APT node, pick the best-matching target node
    best_per_apt = sim_matrix.max(axis=1)  # (N_apt,)

    return float(best_per_apt.mean())


def compute_similarity_detailed(
    target_embeddings: np.ndarray,
    apt_id: str,
    family: str,
    apt_embeddings: np.ndarray,
    normalize: bool = True,
) -> SimilarityResult:
    """
    Compute Eq. 9 similarity and return a detailed result including
    the per-node best-match pairs (useful for explainability).
    """
    if apt_embeddings.shape[0] == 0 or target_embeddings.shape[0] == 0:
        return SimilarityResult(apt_id, family, 0.0, [], 0, 0)

    if normalize:
        apt_n  = np.linalg.norm(apt_embeddings,   axis=1, keepdims=True)
        tgt_n  = np.linalg.norm(target_embeddings, axis=1, keepdims=True)
        apt_e  = apt_embeddings   / np.maximum(apt_n,  1e-8)
        tgt_e  = target_embeddings / np.maximum(tgt_n, 1e-8)
    else:
        apt_e, tgt_e = apt_embeddings, target_embeddings

    sim_matrix = apt_e @ tgt_e.T                      # (N_apt, N_target)
    best_target_idx = sim_matrix.argmax(axis=1)        # (N_apt,)
    best_scores     = sim_matrix[np.arange(len(apt_e)), best_target_idx]

    matched_pairs = [
        (int(i), int(best_target_idx[i]), float(best_scores[i]))
        for i in range(len(apt_e))
    ]

    return SimilarityResult(
        apt_id=apt_id,
        family=family,
        similarity=float(best_scores.mean()),
        matched_pairs=matched_pairs,
        num_apt_entities=len(apt_e),
        num_target_entities=len(tgt_e),
    )


def batch_similarity(
    target_embeddings: np.ndarray,
    fingerprints: list,           # list[APTFingerprint]
) -> list[SimilarityResult]:
    """
    Compute Eq. 9 against all fingerprints in the repository.
    Returns results sorted by similarity (descending).
    """
    results: list[SimilarityResult] = []
    for fp in fingerprints:
        if fp.embeddings is None or fp.embeddings.shape[0] == 0:
            continue
        result = compute_similarity_detailed(
            target_embeddings=target_embeddings,
            apt_id=fp.apt_id,
            family=fp.family,
            apt_embeddings=fp.embeddings,
        )
        results.append(result)
    return sorted(results, key=lambda r: r.similarity, reverse=True)
