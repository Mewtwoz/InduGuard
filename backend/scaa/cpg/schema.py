"""CPG data models — nodes, edges, and the full graph container."""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EdgeKind(str, Enum):
    AST = "AST"
    CFG = "CFG"
    PDG = "PDG"
    CDG = "CDG"   # control-dependence graph (subset of PDG)
    CALL = "CALL"
    REF  = "REF"


@dataclass
class CPGNode:
    node_id: int
    label: str            # e.g. "METHOD", "CALL", "IDENTIFIER", "LITERAL"
    code: str             # decompiled code fragment
    opcode: str = ""      # assembly mnemonic when available
    node_type: str = ""   # RETURN_TYPE / PARAMETER / LOCAL etc.
    line_number: int = -1
    column_number: int = -1
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.node_id,
            "label": self.label,
            "code": self.code,
            "opcode": self.opcode,
            "type": self.node_type,
            "line": self.line_number,
            "attrs": self.attrs,
        }


@dataclass
class CPGEdge:
    src: int
    dst: int
    kind: EdgeKind
    label: str = ""       # e.g. data-flow variable name for PDG edges
    weight: float = 1.0

    def to_dict(self) -> dict:
        return {
            "src": self.src,
            "dst": self.dst,
            "kind": self.kind.value,
            "label": self.label,
            "weight": self.weight,
        }


@dataclass
class CPGraph:
    """Code Property Graph: unified AST + CFG + PDG multigraph."""
    binary_path: str
    function_name: str
    nodes: list[CPGNode] = field(default_factory=list)
    edges: list[CPGEdge] = field(default_factory=list)

    # convenience indices (populated by parser)
    _node_index: dict[int, CPGNode] = field(default_factory=dict, repr=False)

    def build_index(self) -> None:
        self._node_index = {n.node_id: n for n in self.nodes}

    def get_node(self, node_id: int) -> CPGNode | None:
        return self._node_index.get(node_id)

    def ast_edges(self) -> list[CPGEdge]:
        return [e for e in self.edges if e.kind == EdgeKind.AST]

    def cfg_edges(self) -> list[CPGEdge]:
        return [e for e in self.edges if e.kind == EdgeKind.CFG]

    def pdg_edges(self) -> list[CPGEdge]:
        return [e for e in self.edges if e.kind in (EdgeKind.PDG, EdgeKind.CDG)]

    def call_edges(self) -> list[CPGEdge]:
        return [e for e in self.edges if e.kind == EdgeKind.CALL]

    @property
    def node_count(self) -> int:
        return len(self.nodes)

    @property
    def edge_count(self) -> int:
        return len(self.edges)

    def to_networkx(self):
        import networkx as nx
        G = nx.MultiDiGraph()
        for n in self.nodes:
            G.add_node(n.node_id, **n.to_dict())
        for e in self.edges:
            G.add_edge(e.src, e.dst, kind=e.kind.value, label=e.label, weight=e.weight)
        return G
