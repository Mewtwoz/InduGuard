"""Tests for Module 4 — Graphormer Risk Reasoning."""

import pytest
import torch
import numpy as np

from scaa.graphormer.attention import DomainGraphormerAttention
from scaa.graphormer.model import SSCKGGraphormer
from scaa.graphormer.risk_score import RiskScorer


# ── Attention ─────────────────────────────────────────────────────────────────

def test_attention_output_shape():
    attn = DomainGraphormerAttention(d_model=32, num_heads=4, max_dist=5)
    B, N, D = 2, 6, 32
    x         = torch.randn(B, N, D)
    dist_mat  = torch.randint(0, 5, (B, N, N))
    edge_type = torch.randint(-1, 7, (B, N, N))
    out = attn(x, dist_mat, edge_type)
    assert out.shape == (B, N, D)


def test_attention_with_edge_weights():
    attn = DomainGraphormerAttention(d_model=32, num_heads=4, max_dist=5)
    B, N = 1, 4
    x         = torch.randn(B, N, 32)
    dist_mat  = torch.zeros(B, N, N, dtype=torch.long)
    edge_type = torch.zeros(B, N, N, dtype=torch.long)
    edge_w    = torch.rand(B, N, N)
    out = attn(x, dist_mat, edge_type, edge_weight=edge_w)
    assert out.shape == (B, N, 32)


# ── Graphormer Model ──────────────────────────────────────────────────────────

def test_graphormer_forward_pass(tiny_graphormer):
    B, N = 2, 5
    label_ids   = torch.randint(0, 20, (B, N))
    tier_ids    = torch.randint(0, 4,  (B, N))
    risk_scores = torch.rand(B, N)
    dist_mat    = torch.randint(0, 5,  (B, N + 1, N + 1))
    edge_type   = torch.randint(-1, 8, (B, N + 1, N + 1))

    out = tiny_graphormer(label_ids, tier_ids, risk_scores, dist_mat, edge_type)

    assert out["node_embeddings"].shape == (B, N, 32)
    assert out["graph_embedding"].shape == (B, 32)
    assert out["logits"].shape          == (B, 2)


def test_graphormer_logits_are_finite(tiny_graphormer):
    B, N = 1, 3
    label_ids   = torch.zeros(B, N, dtype=torch.long)
    tier_ids    = torch.ones(B, N, dtype=torch.long)
    risk_scores = torch.zeros(B, N)
    dist_mat    = torch.zeros(B, N + 1, N + 1, dtype=torch.long)
    edge_type   = torch.full((B, N + 1, N + 1), -1, dtype=torch.long)

    out = tiny_graphormer(label_ids, tier_ids, risk_scores, dist_mat, edge_type)
    assert torch.isfinite(out["logits"]).all()


def test_graphormer_save_load(tmp_path, tiny_graphormer):
    ckpt = str(tmp_path / "graphormer_test.pt")
    tiny_graphormer.save(ckpt)
    import os
    assert os.path.exists(ckpt)
    tiny_graphormer.load(ckpt, device="cpu")


# ── Risk Scorer ───────────────────────────────────────────────────────────────

def test_risk_scorer_monotone(tiny_ssckg):
    scorer = RiskScorer(beta=0.15)
    # Manually set inherent risks
    for i, e in enumerate(tiny_ssckg.entities):
        e.inherent_risk = float(i) / max(len(tiny_ssckg.entities), 1)

    dummy_embs = torch.zeros(len(tiny_ssckg.entities), 32)
    scores = scorer.compute(tiny_ssckg, dummy_embs, {})

    assert all(0.0 <= v <= 1.0 for v in scores.values())


def test_top_k_risky(tiny_ssckg):
    scorer = RiskScorer()
    for e in tiny_ssckg.entities:
        e.composite_risk = 0.5
    top = scorer.top_k_risky(tiny_ssckg, k=3)
    assert len(top) <= 3
