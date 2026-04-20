"""
SCAAPipeline — end-to-end orchestrator (Figure 1 in paper).

Connects all five modules in sequence:

    binary
      │  Module 1: CPG Extraction
      ▼
    G_cpg
      │  Module 2: Semantic Lifting (Reflexive Prompting)
      ▼
    AnnotatedFunction
      │  Module 3: SSCKG Construction  (Φ_E + Φ_R)
      ▼
    G_ssckg
      │  Module 4: Graphormer Risk Reasoning
      ▼
    node embeddings + composite risk scores
      │  Module 5: APT Fingerprinting
      ▼
    PipelineResult (alerts + risk report)
"""

from __future__ import annotations
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import numpy as np
import torch
import yaml

from .cpg.extractor import CPGExtractor
from .cpg.schema import CPGraph
from .semantic.reflexive import ReflexivePrompter
from .ssckg.transformer import SSCKGTransformer
from .ssckg.schema import SSCKGraph
from .graphormer.model import SSCKGGraphormer
from .graphormer.risk_score import RiskScorer
from .graphormer.train import SSCKGDataset
from .apt.repository import FingerprintRepository
from .apt.detector import APTDetector, APTAlert

logger = logging.getLogger(__name__)


@dataclass
class FunctionResult:
    """Risk analysis result for a single function."""
    function_name:  str
    binary_path:    str
    is_vulnerable:  bool
    risk_score:     float          # max composite_risk across entities
    top_entities:   list[dict]     # top-5 risky entities
    apt_alerts:     list[APTAlert] = field(default_factory=list)
    latency_ms:     float = 0.0


@dataclass
class PipelineResult:
    """Aggregated result for one binary."""
    binary_path:    str
    functions:      list[FunctionResult] = field(default_factory=list)
    total_latency_ms: float = 0.0
    error:          Optional[str] = None

    @property
    def vulnerable_functions(self) -> list[FunctionResult]:
        return [f for f in self.functions if f.is_vulnerable]

    @property
    def max_risk(self) -> float:
        return max((f.risk_score for f in self.functions), default=0.0)

    @property
    def apt_alerts(self) -> list[APTAlert]:
        return [a for f in self.functions for a in f.apt_alerts]

    def summary(self) -> dict:
        return {
            "binary":              self.binary_path,
            "functions_analysed":  len(self.functions),
            "vulnerable_functions": len(self.vulnerable_functions),
            "max_risk":            round(self.max_risk, 4),
            "apt_alerts":          len(self.apt_alerts),
            "latency_ms":          round(self.total_latency_ms, 1),
        }


class SCAAPipeline:
    """
    End-to-end SCAA pipeline.

    Typical usage
    -------------
    pipeline = SCAAPipeline.from_config("config/default.yaml")
    result = pipeline.run("firmware.elf")
    print(result.summary())
    for alert in result.apt_alerts:
        print(alert)
    """

    def __init__(
        self,
        extractor:   CPGExtractor,
        prompter:    ReflexivePrompter,
        transformer: SSCKGTransformer,
        graphormer:  SSCKGGraphormer,
        risk_scorer: RiskScorer,
        apt_detector: APTDetector,
        label_vocab: dict[str, int],
        device: str = "cpu",
        risk_threshold: float = 0.50,
    ):
        self.extractor    = extractor
        self.prompter     = prompter
        self.transformer  = transformer
        self.graphormer   = graphormer
        self.risk_scorer  = risk_scorer
        self.apt_detector = apt_detector
        self.label_vocab  = label_vocab
        self.device       = device
        self.risk_threshold = risk_threshold
        self.graphormer.eval()

    # ── factory ───────────────────────────────────────────────────────────────

    @classmethod
    def from_config(cls, config_path: str = "config/default.yaml") -> "SCAAPipeline":
        with open(config_path) as f:
            cfg = yaml.safe_load(f)

        device = cfg.get("pipeline", {}).get("device", "cpu")

        extractor    = CPGExtractor.from_config(cfg)
        prompter     = ReflexivePrompter.from_config(cfg)
        transformer  = SSCKGTransformer.from_config(cfg)

        label_vocab  = _build_label_vocab()
        graphormer   = SSCKGGraphormer(
            label_vocab_size=len(label_vocab),
            **_graphormer_kwargs(cfg),
        ).to(device)

        # Load checkpoint if available
        ckpt_dir  = Path(cfg.get("graphormer", {}).get("checkpoint_dir", "models/graphormer/"))
        ckpt_path = ckpt_dir / "best.pt"
        if ckpt_path.exists():
            graphormer.load(str(ckpt_path), device)
            logger.info("Loaded Graphormer checkpoint from %s", ckpt_path)
        else:
            logger.warning("No Graphormer checkpoint found — using random weights.")

        risk_scorer  = RiskScorer(beta=cfg.get("graphormer", {}).get("beta", 0.15))

        repo = FingerprintRepository(
            cfg.get("apt", {}).get("fingerprint_dir", "data/apt_fingerprints/")
        )
        repo.load_all()
        apt_detector = APTDetector.from_config(cfg, repo)

        return cls(
            extractor=extractor,
            prompter=prompter,
            transformer=transformer,
            graphormer=graphormer,
            risk_scorer=risk_scorer,
            apt_detector=apt_detector,
            label_vocab=label_vocab,
            device=device,
        )

    # ── main entry point ──────────────────────────────────────────────────────

    def run(self, binary_path: str) -> PipelineResult:
        """Analyse a single binary end-to-end."""
        t_start = time.perf_counter()
        result  = PipelineResult(binary_path=binary_path)

        try:
            for cpg in self.extractor.extract(binary_path):
                fn_result = self._process_function(cpg)
                result.functions.append(fn_result)
        except Exception as exc:
            logger.error("Pipeline failed for %s: %s", binary_path, exc)
            result.error = str(exc)

        result.total_latency_ms = (time.perf_counter() - t_start) * 1000
        logger.info(
            "Pipeline complete: %s — %d functions, %d vulnerable, %.0f ms",
            binary_path,
            len(result.functions),
            len(result.vulnerable_functions),
            result.total_latency_ms,
        )
        return result

    # ── per-function processing ───────────────────────────────────────────────

    def _process_function(self, cpg: CPGraph) -> FunctionResult:
        t0 = time.perf_counter()

        # Stage 2: Semantic Lifting
        decompiled = _cpg_to_pseudocode(cpg)
        annotated  = self.prompter.annotate(cpg, decompiled)

        # Stage 3: SSCKG Construction
        ssckg = self.transformer.transform(cpg, annotated)

        # Stage 4: Graphormer inference
        node_embs, graph_risk = self._graphormer_infer(ssckg)

        # Composite risk diffusion (Eq. 7)
        self.risk_scorer.compute(ssckg, node_embs, self.label_vocab)

        top_entities = [
            e.to_dict()
            for e in sorted(ssckg.entities, key=lambda e: e.composite_risk, reverse=True)[:5]
        ]
        max_risk = max((e.composite_risk for e in ssckg.entities), default=0.0)

        # Stage 5: APT Fingerprinting
        emb_np = node_embs.cpu().numpy() if node_embs.shape[0] > 0 else np.zeros((1, 256))
        apt_alerts = self.apt_detector.detect(cpg.binary_path, emb_np)

        latency = (time.perf_counter() - t0) * 1000

        return FunctionResult(
            function_name=cpg.function_name,
            binary_path=cpg.binary_path,
            is_vulnerable=(graph_risk >= self.risk_threshold),
            risk_score=max_risk,
            top_entities=top_entities,
            apt_alerts=apt_alerts,
            latency_ms=latency,
        )

    @torch.no_grad()
    def _graphormer_infer(
        self, ssckg: SSCKGraph
    ) -> tuple[torch.Tensor, float]:
        """
        Run one forward pass of the Graphormer on the given SSCKG.
        Returns (node_embeddings, graph_risk_probability).
        """
        from .graphormer.train import SSCKGDataset, collate_fn

        dataset = SSCKGDataset([(ssckg, 0)], self.label_vocab)
        batch   = collate_fn([dataset[0]])
        batch   = {k: v.to(self.device) for k, v in batch.items()}

        out = self.graphormer(
            batch["label_ids"],
            batch["tier_ids"],
            batch["risk_scores"],
            batch["dist_mat"],
            batch["edge_type"],
            batch["edge_weight"],
        )
        node_embs   = out["node_embeddings"][0]  # (N, d)
        graph_risk  = torch.softmax(out["logits"], dim=-1)[0, 1].item()
        return node_embs, graph_risk


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _build_label_vocab() -> dict[str, int]:
    """Build label → integer index mapping from the ICS lattice."""
    import json
    from pathlib import Path

    lattice_path = Path(__file__).parents[1] / "data" / "domain" / "ics_lattice.json"
    with open(lattice_path) as f:
        data = json.load(f)

    vocab = {"<PAD>": 0}
    for node in data["nodes"]:
        vocab[node["id"]] = len(vocab)
    return vocab


def _graphormer_kwargs(cfg: dict) -> dict:
    g = cfg.get("graphormer", {})
    return {
        "d_model":   g.get("hidden_dim", 256),
        "num_layers": g.get("num_layers", 6),
        "num_heads":  g.get("num_heads", 8),
        "dropout":    g.get("dropout", 0.1),
        "max_dist":   g.get("max_path_distance", 20),
    }


def _cpg_to_pseudocode(cpg: CPGraph) -> str:
    """Concatenate node code fragments as a rough pseudo-decompilation."""
    lines = [n.code for n in cpg.nodes if n.code.strip()]
    return "\n".join(lines[:200])  # cap at 200 lines for LLM context
