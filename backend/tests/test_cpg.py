"""Tests for Module 1 — CPG Extraction."""

import pytest
from scaa.cpg.schema import CPGraph, CPGNode, CPGEdge, EdgeKind
from scaa.cpg.parser import parse_joern_response


def test_cpg_node_creation():
    node = CPGNode(1, "CALL", "memcpy(dst, src, 100)")
    assert node.node_id == 1
    assert node.label == "CALL"
    assert "memcpy" in node.code


def test_cpg_edge_kinds():
    assert EdgeKind.PDG.value == "PDG"
    assert EdgeKind.CFG.value == "CFG"


def test_cpg_index(tiny_cpg):
    assert tiny_cpg.get_node(0) is not None
    assert tiny_cpg.get_node(99) is None


def test_cpg_edge_filters(tiny_cpg):
    cfg_edges = tiny_cpg.cfg_edges()
    pdg_edges = tiny_cpg.pdg_edges()
    assert len(cfg_edges) == 2
    assert len(pdg_edges) == 2


def test_cpg_counts(tiny_cpg):
    assert tiny_cpg.node_count == 5
    assert tiny_cpg.edge_count == 4


def test_parse_joern_response():
    raw = {
        "nodes": [
            {"id": 10, "label": "METHOD", "properties": {"CODE": "foo()", "LINE_NUMBER": 1}},
            {"id": 11, "label": "CALL",   "properties": {"CODE": "bar()", "LINE_NUMBER": 5}},
        ],
        "edges": [
            {"src": 10, "dst": 11, "label": "CFG", "properties": {}},
        ],
    }
    cpg = parse_joern_response(raw, "test.elf", "foo")
    assert cpg.node_count == 2
    assert cpg.edge_count == 1
    assert cpg.cfg_edges()[0].src == 10


def test_cpg_to_networkx(tiny_cpg):
    G = tiny_cpg.to_networkx()
    assert G.number_of_nodes() == 5
    assert G.number_of_edges() == 4
