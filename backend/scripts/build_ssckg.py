"""
scripts/build_ssckg.py
======================
CLI: extract CPG, run semantic lifting, and build the SSCKG for every
function in a binary.  Results are written as JSON alongside the binary.

Usage
-----
    python scripts/build_ssckg.py firmware.elf [--config config/default.yaml] \
        [--out ssckg_output.json] [--function s7comm_recv]
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build SSCKG from a binary")
    parser.add_argument("binary", help="Path to the binary (.elf/.bin/.exe)")
    parser.add_argument("--config", default="config/default.yaml",
                        help="SCAA config file (default: config/default.yaml)")
    parser.add_argument("--out", default=None,
                        help="Output JSON path (default: <binary>.ssckg.json)")
    parser.add_argument("--function", default=None,
                        help="Limit to a single function name")
    parser.add_argument("--no-risk", action="store_true",
                        help="Skip PageRank risk diffusion step")
    args = parser.parse_args()

    binary = Path(args.binary)
    if not binary.exists():
        logger.error("Binary not found: %s", binary)
        sys.exit(1)

    out_path = Path(args.out) if args.out else binary.with_suffix(".ssckg.json")

    # -- lazy imports so module is fast to load --------------------------------
    import yaml
    from scaa.cpg.extractor import CPGExtractor
    from scaa.semantic.reflexive import ReflexivePrompter
    from scaa.ssckg.transformer import SSCKGTransformer
    from scaa.pipeline import _cpg_to_pseudocode

    with open(args.config) as f:
        cfg = yaml.safe_load(f)

    extractor   = CPGExtractor.from_config(cfg)
    prompter    = ReflexivePrompter.from_config(cfg)
    transformer = SSCKGTransformer.from_config(cfg)

    logger.info("Extracting CPG from %s …", binary)
    t0 = time.perf_counter()
    cpgs = list(extractor.extract(str(binary)))
    logger.info("  %d functions extracted in %.1f s",
                len(cpgs), time.perf_counter() - t0)

    if args.function:
        cpgs = [c for c in cpgs if c.function_name == args.function]
        if not cpgs:
            logger.error("Function '%s' not found in binary", args.function)
            sys.exit(1)

    output: list[dict] = []
    for cpg in cpgs:
        logger.info("  Lifting: %s", cpg.function_name)
        decompiled = _cpg_to_pseudocode(cpg)
        annotated = prompter.annotate(cpg, decompiled)
        ssckg = transformer.transform(cpg, annotated)

        record = {
            "function_name": cpg.function_name,
            "node_count":    len(cpg.nodes),
            "entities": [
                {
                    "id":             e.entity_id,
                    "name":           e.name,
                    "behavior_label": e.behavior_label,
                    "tier":           e.behavior_tier,
                    "inherent_risk":  round(e.inherent_risk, 4),
                    "composite_risk": round(e.composite_risk, 4),
                    "cve_matches":    e.cve_matches,
                }
                for e in ssckg.entities
            ],
            "relations": [
                {
                    "src":      r.src,
                    "dst":      r.dst,
                    "type":     r.relation_type.value,
                    "weight":   r.weight,
                    "evidence": r.evidence,
                }
                for r in ssckg.relations
            ],
            "taint_paths":            len(ssckg.taint_paths()),
            "vulnerability_relations": len(ssckg.vulnerability_relations()),
        }
        output.append(record)

    out_path.write_text(json.dumps(output, indent=2))
    logger.info("Saved %d SSCKG records → %s", len(output), out_path)


if __name__ == "__main__":
    main()
