"""
SSCKG data models — entities, relations, and the knowledge graph container.

The SSCKG  G_ssckg(E, R)  is a typed, directed property graph where:
  - Entities  E  are elevated from CPG nodes (function-level or cluster-level)
  - Relations  R  are typed with one of 8 types from the ontology  Σ_R
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class RelationType(str, Enum):
    # Structural (from E_ast)
    CALLS       = "calls"
    DEPENDS_ON  = "depends_on"
    IMPORTS     = "imports"
    # Data flow (from E_pdg)
    READS_FROM  = "reads_from"
    WRITES_TO   = "writes_to"
    # Vulnerability (E_pdg + NVD)
    TAINTS      = "taints"
    REACHES     = "reaches"
    VULNERABLE_TO = "vulnerable_to"


# Default semantic weights w_vu per relation type (Table 1 in paper)
RELATION_WEIGHTS: dict[RelationType, float] = {
    RelationType.TAINTS:        1.0,
    RelationType.REACHES:       0.9,
    RelationType.VULNERABLE_TO: 1.0,
    RelationType.WRITES_TO:     0.6,
    RelationType.READS_FROM:    0.5,
    RelationType.CALLS:         0.3,
    RelationType.DEPENDS_ON:    0.3,
    RelationType.IMPORTS:       0.2,
}


@dataclass
class SSCKGEntity:
    """
    Elevated entity in the SSCKG.

    Corresponds to one or more CPG nodes collapsed via Φ_E.
    """
    entity_id: str               # unique identifier (e.g. "e_042")
    name: str                    # human-readable name (e.g. "PLC_Read_Request")
    behavior_label: str          # Tier-2 or Tier-3 label from A
    behavior_tier: int           # 1 | 2 | 3
    source_nodes: list[int]      # CPG node IDs that collapsed into this entity
    description: str = ""        # Semantic Lifting summary text
    inherent_risk: float = 0.0   # ρ_inherent(v), computed via SBERT vs CVE
    composite_risk: float = 0.0  # ρ_r(v), set by Graphormer module
    cve_matches: list[str] = field(default_factory=list)
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.entity_id,
            "name": self.name,
            "label": self.behavior_label,
            "tier": self.behavior_tier,
            "description": self.description,
            "inherent_risk": self.inherent_risk,
            "composite_risk": self.composite_risk,
            "cve_matches": self.cve_matches,
        }


@dataclass
class SSCKGRelation:
    """
    Typed relation  r = ⟨e_src, relation_type, e_dst⟩  in the SSCKG.

    Eq. 4: r_flow = ⟨Φ_E(v_input), taints, Φ_E(v_sink)⟩ ∈ R
    """
    src: str                    # entity_id
    dst: str                    # entity_id
    relation_type: RelationType
    weight: float = 1.0         # w_vu from Σ_R
    evidence: str = ""          # e.g. CVE-ID or PDG edge label
    attrs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "src": self.src,
            "dst": self.dst,
            "type": self.relation_type.value,
            "weight": self.weight,
            "evidence": self.evidence,
        }


@dataclass
class SSCKGraph:
    """
    Software Supply Chain Knowledge Graph  G_ssckg(E, R).

    The compact, semantically rich graph used as input to the Graphormer.
    """
    binary_path: str
    entities: list[SSCKGEntity] = field(default_factory=list)
    relations: list[SSCKGRelation] = field(default_factory=list)
    _entity_index: dict[str, SSCKGEntity] = field(default_factory=dict, repr=False)

    def build_index(self) -> None:
        self._entity_index = {e.entity_id: e for e in self.entities}

    def get_entity(self, eid: str) -> Optional[SSCKGEntity]:
        return self._entity_index.get(eid)

    def neighbors(self, eid: str) -> list[str]:
        return [r.dst for r in self.relations if r.src == eid]

    def vulnerability_relations(self) -> list[SSCKGRelation]:
        vuln_types = {RelationType.TAINTS, RelationType.REACHES, RelationType.VULNERABLE_TO}
        return [r for r in self.relations if r.relation_type in vuln_types]

    def taint_paths(self) -> list[tuple[str, str]]:
        return [(r.src, r.dst) for r in self.relations
                if r.relation_type == RelationType.TAINTS]

    @property
    def entity_count(self) -> int:
        return len(self.entities)

    @property
    def relation_count(self) -> int:
        return len(self.relations)

    def to_networkx(self):
        import networkx as nx
        G = nx.DiGraph()
        for e in self.entities:
            G.add_node(e.entity_id, **e.to_dict())
        for r in self.relations:
            G.add_edge(r.src, r.dst, type=r.relation_type.value,
                       weight=r.weight, evidence=r.evidence)
        return G
