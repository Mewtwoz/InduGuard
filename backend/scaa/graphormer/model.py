"""
Domain-adapted Graphormer — full model (§3.4, Eq. 5-6).

Node update rule (Eq. 5):
    z_v^(l+1) = LayerNorm(z_v^(l) + FFN(MultiHeadAttn(z^(l))))

With domain-specific attention bias (Eq. 6) from attention.py.
"""

from __future__ import annotations
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F

from .attention import DomainGraphormerAttention, NUM_RELATION_TYPES


class GraphormerLayer(nn.Module):
    """Single Graphormer encoder layer (Pre-LN variant for stable training)."""

    def __init__(self, d_model: int, num_heads: int, ffn_dim: int, dropout: float):
        super().__init__()
        self.attn = DomainGraphormerAttention(d_model, num_heads, dropout=dropout)
        self.ffn  = nn.Sequential(
            nn.Linear(d_model, ffn_dim),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(ffn_dim, d_model),
            nn.Dropout(dropout),
        )
        self.norm1 = nn.LayerNorm(d_model)
        self.norm2 = nn.LayerNorm(d_model)

    def forward(self, x, dist_mat, edge_type, edge_weight=None, attn_mask=None):
        # Pre-LN attention sub-layer
        residual = x
        x = self.norm1(x)
        x = self.attn(x, dist_mat, edge_type, edge_weight, attn_mask)
        x = residual + x
        # Pre-LN FFN sub-layer
        residual = x
        x = self.norm2(x)
        x = self.ffn(x)
        return residual + x


class SSCKGGraphormer(nn.Module):
    """
    Full Graphormer model for SSCKG-based vulnerability detection.

    Input features per entity node:
      - behaviour label embedding (label_vocab_size categories)
      - tier embedding (0–3)
      - inherent risk scalar

    Output:
      - node embeddings z_v ∈ R^d_model
      - graph-level risk logit (binary: vulnerable / not)
    """

    def __init__(
        self,
        label_vocab_size: int = 75,   # |A| ≈ 75 domain labels
        d_model: int = 256,
        num_layers: int = 6,
        num_heads: int = 8,
        ffn_dim: int = 512,
        dropout: float = 0.1,
        max_dist: int = 20,
        num_classes: int = 2,
    ):
        super().__init__()
        self.d_model = d_model

        # Node input projections
        self.label_embed  = nn.Embedding(label_vocab_size + 1, d_model, padding_idx=0)
        self.tier_embed   = nn.Embedding(4, d_model // 4)
        self.risk_proj    = nn.Linear(1, d_model // 4)
        self.input_proj   = nn.Linear(d_model + d_model // 2, d_model)

        # Virtual [GRAPH] token embedding (analogous to [CLS] in BERT)
        self.graph_token = nn.Parameter(torch.zeros(1, 1, d_model))

        # Graphormer layers
        self.layers = nn.ModuleList([
            GraphormerLayer(d_model, num_heads, ffn_dim, dropout)
            for _ in range(num_layers)
        ])
        self.final_norm = nn.LayerNorm(d_model)

        # Classification head
        self.classifier = nn.Sequential(
            nn.Linear(d_model, d_model // 2),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(d_model // 2, num_classes),
        )

        nn.init.normal_(self.graph_token, std=0.02)

    def forward(
        self,
        label_ids: torch.Tensor,       # (B, N) int
        tier_ids:  torch.Tensor,       # (B, N) int
        risk_scores: torch.Tensor,     # (B, N) float
        dist_mat:  torch.Tensor,       # (B, N+1, N+1) with virtual node
        edge_type: torch.Tensor,       # (B, N+1, N+1)
        edge_weight: torch.Tensor | None = None,
        attn_mask: torch.Tensor | None = None,
    ) -> dict[str, torch.Tensor]:
        """
        Returns
        -------
        {
          "node_embeddings": (B, N, d_model),
          "graph_embedding": (B, d_model),
          "logits":          (B, num_classes),
        }
        """
        B, N = label_ids.shape

        # Build node feature vectors
        lbl_emb  = self.label_embed(label_ids)                     # (B, N, d)
        tier_emb = self.tier_embed(tier_ids)                       # (B, N, d/4)
        risk_emb = self.risk_proj(risk_scores.unsqueeze(-1))       # (B, N, d/4)
        node_feat = torch.cat([lbl_emb, tier_emb, risk_emb], dim=-1)  # (B, N, d+d/2)
        x = self.input_proj(node_feat)                             # (B, N, d)

        # Prepend virtual [GRAPH] token
        graph_tok = self.graph_token.expand(B, -1, -1)            # (B, 1, d)
        x = torch.cat([graph_tok, x], dim=1)                      # (B, N+1, d)

        # Graphormer layers
        for layer in self.layers:
            x = layer(x, dist_mat, edge_type, edge_weight, attn_mask)

        x = self.final_norm(x)

        graph_emb = x[:, 0, :]                                    # (B, d)
        node_emb  = x[:, 1:, :]                                   # (B, N, d)

        logits = self.classifier(graph_emb)                       # (B, num_classes)

        return {
            "node_embeddings": node_emb,
            "graph_embedding": graph_emb,
            "logits": logits,
        }

    def save(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        torch.save(self.state_dict(), path)

    def load(self, path: str, device: str = "cpu") -> None:
        state = torch.load(path, map_location=device)
        self.load_state_dict(state)
