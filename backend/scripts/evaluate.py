"""
CLI: evaluate SCAA against a labelled test set (RQ1–RQ6).

Usage
-----
    python scripts/evaluate.py \\
        --test  data/test_ssckgs.jsonl \\
        --rq    all \\
        --config config/default.yaml \\
        --out   outputs/eval_report.json
"""

from __future__ import annotations
import argparse
import json
import logging
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate SCAA pipeline (RQ1-RQ6)")
    parser.add_argument("--test",   required=True, help="Test JSONL with labelled SSCKGs")
    parser.add_argument("--config", default="config/default.yaml")
    parser.add_argument("--rq",     default="all",
                        help="Which RQs to evaluate: 'all' or comma-separated e.g. '1,2,4'")
    parser.add_argument("--out",    default="outputs/eval_report.json")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    sys.path.insert(0, str(Path(__file__).parents[1]))

    import yaml
    import numpy as np
    from sklearn.metrics import (
        f1_score, precision_score, recall_score,
        roc_auc_score, confusion_matrix,
    )

    with open(args.config) as f:
        cfg = yaml.safe_load(f)

    rqs_to_run = (
        {1, 2, 3, 4, 5, 6}
        if args.rq == "all"
        else {int(r) for r in args.rq.split(",")}
    )

    report: dict = {"config": args.config, "rqs": {}}

    # Load test samples
    test_records = []
    with open(args.test) as f:
        for line in f:
            test_records.append(json.loads(line))

    print(f"Loaded {len(test_records)} test samples.")

    # ── Placeholder evaluation logic (replaced with real model in production) ─

    if 1 in rqs_to_run:
        # RQ1: Comparative Efficacy — F1, Precision, Recall across datasets
        labels = [r.get("label", 0) for r in test_records]
        preds  = [r.get("predicted", 0) for r in test_records]  # from model output
        scores = [r.get("risk_score", 0.0) for r in test_records]

        if any(p != 0 for p in preds):
            f1  = f1_score(labels, preds, zero_division=0)
            pr  = precision_score(labels, preds, zero_division=0)
            rc  = recall_score(labels, preds, zero_division=0)
            auc = roc_auc_score(labels, scores) if len(set(labels)) > 1 else 0.0
            report["rqs"]["RQ1"] = {"F1": f1, "Precision": pr, "Recall": rc, "AUC": auc}
            print(f"RQ1  F1={f1:.4f}  Pr={pr:.4f}  Rc={rc:.4f}  AUC={auc:.4f}")
        else:
            print("RQ1  Skipped (no predictions found in test file).")

    if 2 in rqs_to_run:
        # RQ2: Ablation — report component-wise delta
        print("RQ2  Ablation analysis requires separate ablation test sets.")
        report["rqs"]["RQ2"] = {"note": "Run with ablation variants: --rq 2 --ablation"}

    if 3 in rqs_to_run:
        # RQ3: Zero-day / APT detection
        apt_labels = [r.get("apt_label", 0) for r in test_records]
        apt_sims   = [r.get("apt_similarity", 0.0) for r in test_records]
        if any(s > 0 for s in apt_sims):
            tau = cfg.get("apt", {}).get("tau_apt", 0.72)
            apt_preds = [1 if s >= tau else 0 for s in apt_sims]
            apt_f1 = f1_score(apt_labels, apt_preds, zero_division=0)
            report["rqs"]["RQ3"] = {"APT_F1": apt_f1, "tau_apt": tau}
            print(f"RQ3  APT F1={apt_f1:.4f}  τ={tau:.3f}")

    if 4 in rqs_to_run:
        # RQ4: Semantic Lifting Fidelity (EVR)
        preds_lbl  = [r.get("predicted_label", "") for r in test_records]
        ground_lbl = [r.get("ground_truth_label", "") for r in test_records]
        from scaa.semantic.domain import get_domain
        from scaa.semantic.galois import GaloisConnection, EVRTracker
        domain = get_domain()
        gc = GaloisConnection(domain)
        tracker = EVRTracker()
        for pred, gt in zip(preds_lbl, ground_lbl):
            if pred and gt:
                state = gc.alpha(pred, 1.0)
                tracker.record(gc.is_sound(state, gt))
        if tracker.total > 0:
            report["rqs"]["RQ4"] = {
                "EVR": tracker.evr,
                "alignment_rate": tracker.alignment_rate,
                "samples": tracker.total,
            }
            print(f"RQ4  EVR={tracker.evr:.4f}  Alignment={tracker.alignment_rate:.4f}")

    if 5 in rqs_to_run:
        print("RQ5  Sensitivity analysis requires grid-search runs (see scripts/sensitivity.py).")
        report["rqs"]["RQ5"] = {"note": "Grid-search over beta, tau_apt, dbscan_eps"}

    if 6 in rqs_to_run:
        # RQ6: Industrial Practicability — throughput & detection on real CVEs
        latencies = [r.get("latency_ms", 0.0) for r in test_records]
        if latencies:
            report["rqs"]["RQ6"] = {
                "avg_latency_ms": float(np.mean(latencies)),
                "p95_latency_ms": float(np.percentile(latencies, 95)),
            }
            print(f"RQ6  Avg latency={np.mean(latencies):.0f} ms  "
                  f"P95={np.percentile(latencies, 95):.0f} ms")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\nEvaluation report written to {out_path}")


if __name__ == "__main__":
    main()
