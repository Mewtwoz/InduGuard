"""
CLI: train the Graphormer risk model on SSCKG samples.

Usage
-----
    python scripts/train_graphormer.py \\
        --train data/train_ssckgs.jsonl \\
        --val   data/val_ssckgs.jsonl   \\
        --config config/default.yaml
"""

from __future__ import annotations
import argparse
import json
import logging
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SCAA Graphormer risk model")
    parser.add_argument("--train",  required=True, help="Train set JSONL of SSCKG samples")
    parser.add_argument("--val",    required=True, help="Validation set JSONL")
    parser.add_argument("--config", default="config/default.yaml")
    parser.add_argument("--epochs", type=int, default=None)
    parser.add_argument("--batch",  type=int, default=None)
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    sys.path.insert(0, str(Path(__file__).parents[1]))

    import yaml
    import torch
    from scaa.pipeline import _build_label_vocab, _graphormer_kwargs
    from scaa.graphormer.model import SSCKGGraphormer
    from scaa.graphormer.train import GraphormerTrainer
    from scaa.ssckg.schema import SSCKGraph, SSCKGEntity, SSCKGRelation, RelationType

    with open(args.config) as f:
        cfg = yaml.safe_load(f)

    label_vocab = _build_label_vocab()
    device = cfg.get("pipeline", {}).get("device", "cpu")

    model = SSCKGGraphormer(
        label_vocab_size=len(label_vocab),
        **_graphormer_kwargs(cfg),
    )

    def load_samples(path: str) -> list[tuple[SSCKGraph, int]]:
        samples = []
        with open(path) as f:
            for line in f:
                rec = json.loads(line)
                # Reconstruct lightweight SSCKGraph from serialised dict
                ssckg = SSCKGraph(binary_path=rec.get("binary_path", ""))
                for e_dict in rec.get("entities", []):
                    ssckg.entities.append(SSCKGEntity(
                        entity_id=e_dict["id"],
                        name=e_dict.get("name", ""),
                        behavior_label=e_dict.get("label", "Unknown_Behavior"),
                        behavior_tier=e_dict.get("tier", 1),
                        source_nodes=[],
                        description=e_dict.get("description", ""),
                        inherent_risk=e_dict.get("inherent_risk", 0.0),
                    ))
                for r_dict in rec.get("relations", []):
                    ssckg.relations.append(SSCKGRelation(
                        src=r_dict["src"],
                        dst=r_dict["dst"],
                        relation_type=RelationType(r_dict["type"]),
                        weight=r_dict.get("weight", 0.5),
                    ))
                ssckg.build_index()
                label = int(rec.get("label", 0))
                samples.append((ssckg, label))
        return samples

    print(f"Loading training data from {args.train}…")
    train_samples = load_samples(args.train)
    val_samples   = load_samples(args.val)
    print(f"  Train: {len(train_samples)} samples  |  Val: {len(val_samples)} samples")

    # Class imbalance weight (mirrors ~1:16 ratio in Big-Vul)
    class_weights = torch.tensor([1.0, 16.0])

    trainer = GraphormerTrainer(
        model=model,
        label_vocab=label_vocab,
        device=device,
        class_weights=class_weights,
        checkpoint_dir=cfg.get("graphormer", {}).get("checkpoint_dir", "models/graphormer/"),
    )
    history = trainer.fit(
        train_samples=train_samples,
        val_samples=val_samples,
        epochs=args.epochs or cfg.get("graphormer", {}).get("epochs", 50),
        batch_size=args.batch or cfg.get("pipeline", {}).get("batch_size", 32),
    )

    best_f1 = max(history["val_f1"])
    print(f"\nTraining complete. Best val F1: {best_f1:.4f}")


if __name__ == "__main__":
    main()
