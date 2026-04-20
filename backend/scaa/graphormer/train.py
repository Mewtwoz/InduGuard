"""
Graphormer training loop (§3.4).

Converts SSCKG graphs to batched tensors and trains the SSCKGGraphormer
with weighted cross-entropy loss (to handle class imbalance).
"""

from __future__ import annotations
import json
import logging
import random
from pathlib import Path
from typing import Optional

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import Dataset, DataLoader

from ..ssckg.schema import SSCKGraph, RelationType
from .model import SSCKGGraphormer

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Dataset
# ─────────────────────────────────────────────────────────────────────────────

class SSCKGDataset(Dataset):
    """
    Each sample is a (SSCKGraph, label) pair where label ∈ {0: benign, 1: vulnerable}.
    """

    def __init__(
        self,
        samples: list[tuple[SSCKGraph, int]],
        label_vocab: dict[str, int],
        max_nodes: int = 512,
        max_dist: int = 20,
    ):
        self.samples   = samples
        self.label_vocab = label_vocab
        self.max_nodes = max_nodes
        self.max_dist  = max_dist

    def __len__(self) -> int:
        return len(self.samples)

    def __getitem__(self, idx: int) -> dict[str, torch.Tensor]:
        ssckg, target = self.samples[idx]
        return {**self._encode(ssckg), "target": torch.tensor(target, dtype=torch.long)}

    def _encode(self, ssckg: SSCKGraph) -> dict[str, torch.Tensor]:
        entities = ssckg.entities[:self.max_nodes]
        N = len(entities)
        eid_to_idx = {e.entity_id: i for i, e in enumerate(entities)}

        label_ids   = torch.zeros(N, dtype=torch.long)
        tier_ids    = torch.zeros(N, dtype=torch.long)
        risk_scores = torch.zeros(N, dtype=torch.float32)

        for i, ent in enumerate(entities):
            label_ids[i]   = self.label_vocab.get(ent.behavior_label, 0)
            tier_ids[i]    = max(0, min(3, ent.behavior_tier))
            risk_scores[i] = float(ent.inherent_risk)

        # Build (N+1)×(N+1) distance and edge-type matrices
        # (index 0 = virtual [GRAPH] token; distance to all nodes = 1)
        dist_mat   = torch.full((N + 1, N + 1), self.max_dist, dtype=torch.long)
        edge_type  = torch.full((N + 1, N + 1), -1, dtype=torch.long)
        edge_weight= torch.zeros(N + 1, N + 1, dtype=torch.float32)

        # Virtual token distances
        dist_mat[0, :] = 1
        dist_mat[:, 0] = 1
        dist_mat[0, 0] = 0

        # Self-distances
        for i in range(1, N + 1):
            dist_mat[i, i] = 0

        # BFS shortest paths within the SSCKG
        adj: dict[int, list[int]] = {i: [] for i in range(N)}
        for rel in ssckg.relations:
            si = eid_to_idx.get(rel.src)
            di = eid_to_idx.get(rel.dst)
            if si is not None and di is not None and si != di:
                adj[si].append(di)
                adj[di].append(si)
                rt_idx = list(RelationType).index(rel.relation_type)
                edge_type[si + 1, di + 1] = rt_idx
                edge_type[di + 1, si + 1] = rt_idx
                edge_weight[si + 1, di + 1] = rel.weight
                edge_weight[di + 1, si + 1] = rel.weight

        # BFS for all-pairs distances (capped at max_dist)
        for src in range(N):
            visited = {src: 0}
            queue = [src]
            while queue:
                u = queue.pop(0)
                d = visited[u]
                if d >= self.max_dist:
                    break
                for v in adj[u]:
                    if v not in visited:
                        visited[v] = d + 1
                        queue.append(v)
            for dst, d in visited.items():
                dist_mat[src + 1, dst + 1] = d

        return {
            "label_ids":    label_ids,
            "tier_ids":     tier_ids,
            "risk_scores":  risk_scores,
            "dist_mat":     dist_mat,
            "edge_type":    edge_type,
            "edge_weight":  edge_weight,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Collate — pad variable-length graphs to same N in a batch
# ─────────────────────────────────────────────────────────────────────────────

def _pad_to(t: torch.Tensor, size: int, value=0) -> torch.Tensor:
    """Pad a 1-D or 2-D tensor to `size` in all dims."""
    if t.dim() == 1:
        pad = torch.full((size - t.shape[0],), value, dtype=t.dtype)
        return torch.cat([t, pad])
    else:  # 2-D (N+1) × (N+1) → (size) × (size)
        n = t.shape[0]
        new = torch.full((size, size), value, dtype=t.dtype)
        new[:n, :n] = t
        return new


def collate_fn(batch: list[dict]) -> dict[str, torch.Tensor]:
    max_n = max(b["label_ids"].shape[0] for b in batch)
    max_m = max_n + 1  # includes virtual token

    label_ids_b    = torch.stack([_pad_to(b["label_ids"],   max_n)     for b in batch])
    tier_ids_b     = torch.stack([_pad_to(b["tier_ids"],    max_n)     for b in batch])
    risk_scores_b  = torch.stack([_pad_to(b["risk_scores"], max_n, 0.) for b in batch])
    dist_mat_b     = torch.stack([_pad_to(b["dist_mat"],    max_m, 20) for b in batch])
    edge_type_b    = torch.stack([_pad_to(b["edge_type"],   max_m, -1) for b in batch])
    edge_weight_b  = torch.stack([_pad_to(b["edge_weight"], max_m, 0.) for b in batch])
    targets        = torch.stack([b["target"] for b in batch])

    return {
        "label_ids":   label_ids_b,
        "tier_ids":    tier_ids_b,
        "risk_scores": risk_scores_b,
        "dist_mat":    dist_mat_b,
        "edge_type":   edge_type_b,
        "edge_weight": edge_weight_b,
        "target":      targets,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Trainer
# ─────────────────────────────────────────────────────────────────────────────

class GraphormerTrainer:

    def __init__(
        self,
        model: SSCKGGraphormer,
        label_vocab: dict[str, int],
        device: str = "cuda",
        lr: float = 1e-4,
        weight_decay: float = 1e-2,
        class_weights: Optional[torch.Tensor] = None,
        checkpoint_dir: str = "models/graphormer/",
    ):
        self.model = model.to(device)
        self.label_vocab = label_vocab
        self.device = device
        self.checkpoint_dir = Path(checkpoint_dir)
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)

        self.optimizer = torch.optim.AdamW(
            model.parameters(), lr=lr, weight_decay=weight_decay
        )
        self.scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
            self.optimizer, T_max=100
        )
        self.criterion = nn.CrossEntropyLoss(
            weight=class_weights.to(device) if class_weights is not None else None
        )

    def fit(
        self,
        train_samples: list[tuple[SSCKGraph, int]],
        val_samples: list[tuple[SSCKGraph, int]],
        epochs: int = 50,
        batch_size: int = 32,
        patience: int = 10,
    ) -> dict:
        train_ds = SSCKGDataset(train_samples, self.label_vocab)
        val_ds   = SSCKGDataset(val_samples,   self.label_vocab)

        train_loader = DataLoader(train_ds, batch_size=batch_size,
                                  shuffle=True, collate_fn=collate_fn)
        val_loader   = DataLoader(val_ds,   batch_size=batch_size,
                                  shuffle=False, collate_fn=collate_fn)

        best_val_loss = float("inf")
        no_improve = 0
        history: dict = {"train_loss": [], "val_loss": [], "val_f1": []}

        for epoch in range(1, epochs + 1):
            train_loss = self._train_epoch(train_loader)
            val_loss, val_f1 = self._eval_epoch(val_loader)
            self.scheduler.step()

            history["train_loss"].append(train_loss)
            history["val_loss"].append(val_loss)
            history["val_f1"].append(val_f1)

            logger.info(
                "Epoch %3d | train_loss=%.4f | val_loss=%.4f | val_F1=%.4f",
                epoch, train_loss, val_loss, val_f1,
            )

            if val_loss < best_val_loss:
                best_val_loss = val_loss
                no_improve = 0
                self.model.save(str(self.checkpoint_dir / "best.pt"))
            else:
                no_improve += 1
                if no_improve >= patience:
                    logger.info("Early stopping at epoch %d", epoch)
                    break

        return history

    def _train_epoch(self, loader: DataLoader) -> float:
        self.model.train()
        total_loss = 0.0
        for batch in loader:
            batch = {k: v.to(self.device) for k, v in batch.items()}
            self.optimizer.zero_grad()
            out = self.model(
                batch["label_ids"], batch["tier_ids"], batch["risk_scores"],
                batch["dist_mat"], batch["edge_type"], batch["edge_weight"],
            )
            loss = self.criterion(out["logits"], batch["target"])
            loss.backward()
            nn.utils.clip_grad_norm_(self.model.parameters(), 1.0)
            self.optimizer.step()
            total_loss += loss.item() * len(batch["target"])
        return total_loss / max(len(loader.dataset), 1)

    @torch.no_grad()
    def _eval_epoch(self, loader: DataLoader) -> tuple[float, float]:
        from sklearn.metrics import f1_score
        self.model.eval()
        total_loss, all_preds, all_targets = 0.0, [], []
        for batch in loader:
            batch = {k: v.to(self.device) for k, v in batch.items()}
            out = self.model(
                batch["label_ids"], batch["tier_ids"], batch["risk_scores"],
                batch["dist_mat"], batch["edge_type"], batch["edge_weight"],
            )
            loss = self.criterion(out["logits"], batch["target"])
            total_loss += loss.item() * len(batch["target"])
            preds = out["logits"].argmax(dim=-1).cpu().tolist()
            all_preds.extend(preds)
            all_targets.extend(batch["target"].cpu().tolist())

        avg_loss = total_loss / max(len(loader.dataset), 1)
        f1 = f1_score(all_targets, all_preds, zero_division=0)
        return avg_loss, f1
