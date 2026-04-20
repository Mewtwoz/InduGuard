"""
Domain-specific Graphormer attention (§3.4, Eq. 6).

Standard Graphormer biases attention by shortest-path distance only.
Our extension adds an edge-type bias modulated by the semantic weight w_vu:

    A_ij = (z_i W_Q)(z_j W_K)ᵀ / √d  +  b_φ(vi,vj)  +  b_φ(e_ij) · w_vu

where:
  b_φ  — learnable spatial bias (index = shortest-path distance)
  b_φ  — learnable edge-type bias (index = RelationType ordinal)
  w_vu — semantic weight from Σ_R (amplifies taints/reaches over calls)
"""

from __future__ import annotations
import math

import torch
import torch.nn as nn
import torch.nn.functional as F

from ..ssckg.schema import RelationType, RELATION_WEIGHTS


# Map RelationType → integer index for the learnable edge-type bias table
_RELATION_IDX: dict[str, int] = {rt.value: i for i, rt in enumerate(RelationType)}
NUM_RELATION_TYPES = len(RelationType)

# Default semantic weight vector (used when no edge-weight matrix is passed)
_DEFAULT_WEIGHTS = torch.tensor(
    [RELATION_WEIGHTS[rt] for rt in RelationType], dtype=torch.float32
)


class DomainGraphormerAttention(nn.Module):
    """
    Multi-head self-attention with:
      - spatial bias  b_φ  (shortest-path distance, clamped to max_dist)
      - edge-type bias b_φ  (relation type), modulated by w_vu

    Inputs
    ------
    x          : (B, N, d_model) node embeddings
    dist_mat   : (B, N, N) shortest-path distances (int, clamped to max_dist)
    edge_type  : (B, N, N) relation type indices (-1 = no direct edge)
    edge_weight: (B, N, N) semantic weights w_vu (float, default from Σ_R)
    attn_mask  : (B, N, N) boolean mask (True = ignore)
    """

    def __init__(
        self,
        d_model: int = 256,
        num_heads: int = 8,
        max_dist: int = 20,
        dropout: float = 0.1,
    ):
        super().__init__()
        assert d_model % num_heads == 0
        self.d_model = d_model
        self.num_heads = num_heads
        self.head_dim = d_model // num_heads
        self.max_dist = max_dist

        self.W_Q = nn.Linear(d_model, d_model, bias=False)
        self.W_K = nn.Linear(d_model, d_model, bias=False)
        self.W_V = nn.Linear(d_model, d_model, bias=False)
        self.W_O = nn.Linear(d_model, d_model)

        # Learnable spatial bias (one scalar per distance bucket)
        self.spatial_bias = nn.Embedding(max_dist + 1, num_heads)
        # Learnable edge-type bias (one scalar per relation type + "no edge")
        self.edge_type_bias = nn.Embedding(NUM_RELATION_TYPES + 1, num_heads)

        self.dropout = nn.Dropout(dropout)
        self._reset_parameters()

    def _reset_parameters(self) -> None:
        nn.init.xavier_uniform_(self.W_Q.weight)
        nn.init.xavier_uniform_(self.W_K.weight)
        nn.init.xavier_uniform_(self.W_V.weight)
        nn.init.xavier_uniform_(self.W_O.weight)
        nn.init.zeros_(self.spatial_bias.weight)
        nn.init.zeros_(self.edge_type_bias.weight)

    def forward(
        self,
        x: torch.Tensor,
        dist_mat: torch.Tensor,
        edge_type: torch.Tensor,
        edge_weight: torch.Tensor | None = None,
        attn_mask: torch.Tensor | None = None,
    ) -> torch.Tensor:
        B, N, _ = x.shape
        H, D = self.num_heads, self.head_dim

        # Project Q, K, V
        Q = self.W_Q(x).view(B, N, H, D).transpose(1, 2)  # (B, H, N, D)
        K = self.W_K(x).view(B, N, H, D).transpose(1, 2)
        V = self.W_V(x).view(B, N, H, D).transpose(1, 2)

        # Scaled dot-product scores
        scale = math.sqrt(D)
        scores = torch.matmul(Q, K.transpose(-2, -1)) / scale  # (B, H, N, N)

        # ── spatial bias b_φ ──────────────────────────────────────────────────
        dist_clamped = dist_mat.clamp(0, self.max_dist)          # (B, N, N)
        sp_bias = self.spatial_bias(dist_clamped)                # (B, N, N, H)
        sp_bias = sp_bias.permute(0, 3, 1, 2)                   # (B, H, N, N)
        scores = scores + sp_bias

        # ── edge-type bias b_φ · w_vu ─────────────────────────────────────────
        # edge_type: -1 means no direct edge → mapped to index NUM_RELATION_TYPES
        edge_idx = (edge_type + 1).clamp(0, NUM_RELATION_TYPES)  # (B, N, N)
        et_bias = self.edge_type_bias(edge_idx)                  # (B, N, N, H)
        et_bias = et_bias.permute(0, 3, 1, 2)                   # (B, H, N, N)

        if edge_weight is not None:
            w = edge_weight.unsqueeze(1).expand_as(et_bias)     # (B, H, N, N)
            scores = scores + et_bias * w
        else:
            scores = scores + et_bias

        # ── masking & softmax ─────────────────────────────────────────────────
        if attn_mask is not None:
            scores = scores.masked_fill(attn_mask.unsqueeze(1), float("-inf"))

        attn = F.softmax(scores, dim=-1)
        attn = self.dropout(attn)

        out = torch.matmul(attn, V)                              # (B, H, N, D)
        out = out.transpose(1, 2).contiguous().view(B, N, self.d_model)
        return self.W_O(out)
