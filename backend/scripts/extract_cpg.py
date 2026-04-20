"""
CLI: extract CPG(s) from a binary and save as JSON.

Usage
-----
    python scripts/extract_cpg.py firmware.elf --out cpg_output/
"""

from __future__ import annotations
import argparse
import json
import logging
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract Code Property Graph from binary")
    parser.add_argument("binary", help="Path to PE/ELF/firmware binary")
    parser.add_argument("--out", default="outputs/cpg/", help="Output directory")
    parser.add_argument("--config", default="config/default.yaml")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    sys.path.insert(0, str(Path(__file__).parents[1]))

    import yaml
    from scaa.cpg.extractor import CPGExtractor

    with open(args.config) as f:
        cfg = yaml.safe_load(f)

    extractor = CPGExtractor.from_config(cfg)
    out_dir   = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    for i, cpg in enumerate(extractor.extract(args.binary)):
        out_path = out_dir / f"{Path(args.binary).stem}_fn{i:04d}.json"
        with open(out_path, "w") as f:
            json.dump({
                "binary_path":    cpg.binary_path,
                "function_name":  cpg.function_name,
                "nodes":          [n.to_dict() for n in cpg.nodes],
                "edges":          [e.to_dict() for e in cpg.edges],
            }, f, indent=2)

        print(f"  [{i:04d}] {cpg.function_name} — "
              f"{cpg.node_count} nodes, {cpg.edge_count} edges → {out_path}")

    print(f"\nCPGs saved to {out_dir}")


if __name__ == "__main__":
    main()
