"""
Shared pytest fixtures for the SCAA test suite.
All fixtures operate on synthetic in-memory data — no GPU or external
services required.
"""

from __future__ import annotations
import sys
from pathlib import Path

import pytest

# Make the package importable from the repo root
sys.path.insert(0, str(Path(__file__).parents[1]))


# ── CPG fixtures ──────────────────────────────────────────────────────────────

@pytest.fixture
def tiny_cpg():
    """A minimal CPGraph with 5 nodes and 4 edges covering all edge kinds."""
    from scaa.cpg.schema import CPGraph, CPGNode, CPGEdge, EdgeKind

    cpg = CPGraph(binary_path="test.elf", function_name="vuln_fn")
    cpg.nodes = [
        CPGNode(0, "METHOD",     "vuln_fn(char *buf)",      line_number=1),
        CPGNode(1, "CALL",       "recv(sock, buf, 256, 0)", line_number=5),
        CPGNode(2, "CALL",       "memcpy(dst, buf, size)",  line_number=10),
        CPGNode(3, "IDENTIFIER", "size",                    line_number=8),
        CPGNode(4, "RETURN",     "return 0;",               line_number=15),
    ]
    cpg.edges = [
        CPGEdge(0, 1, EdgeKind.CFG),
        CPGEdge(1, 2, EdgeKind.PDG, label="buf"),
        CPGEdge(3, 2, EdgeKind.PDG, label="size"),
        CPGEdge(2, 4, EdgeKind.CFG),
    ]
    cpg.build_index()
    return cpg


# ── Annotated function fixture ────────────────────────────────────────────────

@pytest.fixture
def tiny_annotated(tiny_cpg):
    from scaa.semantic.reflexive import AnnotatedFunction

    return AnnotatedFunction(
        binary_path=tiny_cpg.binary_path,
        function_name=tiny_cpg.function_name,
        decompiled_code="recv(sock, buf, 256, 0);\nmemcpy(dst, buf, size);",
        verified_blocks=[
            {"block_id": 0, "label": "Raw_Recv",      "confidence": 0.90,
             "rationale": "recv() syscall detected"},
            {"block_id": 1, "label": "Buffer_Copy",   "confidence": 0.85,
             "rationale": "memcpy with external size"},
        ],
        rejected_blocks=[],
    )


# ── SSCKG fixture ──────────────────────────────────────────────────────────────

@pytest.fixture
def tiny_ssckg(tiny_cpg, tiny_annotated):
    from scaa.ssckg.transformer import SSCKGTransformer

    transformer = SSCKGTransformer(dbscan_eps=0.30, dbscan_min_samples=2)
    return transformer.transform(tiny_cpg, tiny_annotated)


# ── Abstract domain ───────────────────────────────────────────────────────────

@pytest.fixture
def domain():
    from scaa.semantic.domain import AbstractDomain
    lattice = Path(__file__).parents[1] / "data" / "domain" / "ics_lattice.json"
    return AbstractDomain(lattice)


# ── Tiny Graphormer ───────────────────────────────────────────────────────────

@pytest.fixture
def tiny_graphormer():
    from scaa.graphormer.model import SSCKGGraphormer

    return SSCKGGraphormer(
        label_vocab_size=20,
        d_model=32,
        num_layers=2,
        num_heads=4,
        ffn_dim=64,
        dropout=0.0,
        max_dist=5,
    )


# ── Fingerprint repository (in-memory seed) ───────────────────────────────────

@pytest.fixture
def seed_repo(tmp_path):
    from scaa.apt.repository import FingerprintRepository

    repo = FingerprintRepository(str(tmp_path / "fingerprints"))
    repo.load_all()   # seeds from SEED_FINGERPRINTS
    return repo
