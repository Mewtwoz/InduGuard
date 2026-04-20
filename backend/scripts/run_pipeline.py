"""
CLI: run the full SCAA pipeline on one or more binaries.

Usage
-----
    python scripts/run_pipeline.py firmware.elf
    python scripts/run_pipeline.py --config config/default.yaml *.elf
    python scripts/run_pipeline.py --json-out results.json firmware.elf
"""

from __future__ import annotations
import argparse
import json
import logging
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="SCAA: Supply Chain Analysis Agent — full pipeline"
    )
    parser.add_argument("binaries", nargs="+", help="Path(s) to binary/firmware files")
    parser.add_argument("--config", default="config/default.yaml",
                        help="Pipeline configuration file")
    parser.add_argument("--json-out", default=None,
                        help="Write JSON results to this file")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s — %(message)s",
    )

    # Import here so the module is only loaded when the CLI is invoked
    sys.path.insert(0, str(Path(__file__).parents[1]))
    from scaa.pipeline import SCAAPipeline

    pipeline = SCAAPipeline.from_config(args.config)

    all_results = []
    for binary in args.binaries:
        print(f"\n── Analysing: {binary}")
        result = pipeline.run(binary)
        summary = result.summary()
        print(f"   Vulnerable functions : {summary['vulnerable_functions']}/{summary['functions_analysed']}")
        print(f"   Max risk score       : {summary['max_risk']:.4f}")
        print(f"   APT alerts           : {summary['apt_alerts']}")
        print(f"   Latency              : {summary['latency_ms']:.0f} ms")

        for alert in result.apt_alerts:
            print(f"   [ALERT] {alert}")

        all_results.append(summary)

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(all_results, f, indent=2)
        print(f"\nResults written to {args.json_out}")


if __name__ == "__main__":
    main()
