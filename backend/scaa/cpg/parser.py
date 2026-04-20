"""Parse raw Joern query responses into CPGraph objects."""

from __future__ import annotations
import json
import logging
from typing import Any

from .schema import CPGNode, CPGEdge, CPGraph, EdgeKind

logger = logging.getLogger(__name__)

# Joern label → EdgeKind mapping
_EDGE_KIND_MAP: dict[str, EdgeKind] = {
    "AST":      EdgeKind.AST,
    "CFG":      EdgeKind.CFG,
    "PDG":      EdgeKind.PDG,
    "CDG":      EdgeKind.CDG,
    "CALL":     EdgeKind.CALL,
    "REACHING_DEF": EdgeKind.PDG,
    "REF":      EdgeKind.REF,
}


def parse_joern_response(
    response: dict[str, Any],
    binary_path: str,
    function_name: str,
) -> CPGraph:
    """
    Convert a Joern REST query result dict into a CPGraph.

    Expected shape (Joern cpgserver /query JSON):
    {
      "nodes": [{"id": int, "label": str, "properties": {...}}, ...],
      "edges": [{"src": int, "dst": int, "label": str, "properties": {...}}, ...]
    }
    """
    graph = CPGraph(binary_path=binary_path, function_name=function_name)

    for raw_node in response.get("nodes", []):
        props = raw_node.get("properties", {})
        node = CPGNode(
            node_id=int(raw_node["id"]),
            label=raw_node.get("label", "UNKNOWN"),
            code=props.get("CODE", ""),
            opcode=props.get("DISPATCH_TYPE", ""),
            node_type=props.get("TYPE_FULL_NAME", ""),
            line_number=int(props.get("LINE_NUMBER", -1)),
            column_number=int(props.get("COLUMN_NUMBER", -1)),
            attrs=props,
        )
        graph.nodes.append(node)

    for raw_edge in response.get("edges", []):
        kind_str = raw_edge.get("label", "AST").upper()
        kind = _EDGE_KIND_MAP.get(kind_str, EdgeKind.AST)
        props = raw_edge.get("properties", {})
        edge = CPGEdge(
            src=int(raw_edge["src"]),
            dst=int(raw_edge["dst"]),
            kind=kind,
            label=props.get("VARIABLE", props.get("label", "")),
        )
        graph.edges.append(edge)

    graph.build_index()
    logger.debug(
        "Parsed CPG for %s::%s — %d nodes, %d edges",
        binary_path, function_name, graph.node_count, graph.edge_count,
    )
    return graph


def parse_joern_json_file(path: str, binary_path: str, function_name: str) -> CPGraph:
    with open(path) as f:
        data = json.load(f)
    return parse_joern_response(data, binary_path, function_name)


def cpg_from_networkx(G, binary_path: str, function_name: str) -> CPGraph:
    """Reconstruct CPGraph from a previously serialised NetworkX graph."""
    import networkx as nx
    graph = CPGraph(binary_path=binary_path, function_name=function_name)
    for nid, attrs in G.nodes(data=True):
        graph.nodes.append(CPGNode(
            node_id=nid,
            label=attrs.get("label", ""),
            code=attrs.get("code", ""),
            opcode=attrs.get("opcode", ""),
            node_type=attrs.get("type", ""),
            line_number=attrs.get("line", -1),
            attrs={k: v for k, v in attrs.items()
                   if k not in ("label", "code", "opcode", "type", "line")},
        ))
    for src, dst, edata in G.edges(data=True):
        graph.edges.append(CPGEdge(
            src=src, dst=dst,
            kind=_EDGE_KIND_MAP.get(edata.get("kind", "AST"), EdgeKind.AST),
            label=edata.get("label", ""),
            weight=edata.get("weight", 1.0),
        ))
    graph.build_index()
    return graph
