"""
Relation Extraction  Φ_R  — Module 3, step 2 (§3.3.2).

Maps CPG edges to typed SSCKG relations from the ontology Σ_R:
  Structural : calls | depends_on | imports
  Data flow  : reads_from | writes_to
  Vulnerability: taints | reaches | vulnerable_to

The taint relation triplet (Eq. 4):
  r_flow = ⟨Φ_E(v_input), taints, Φ_E(v_sink)⟩ ∈ R
"""

from __future__ import annotations
import logging
import re
from typing import Optional

from ..cpg.schema import CPGraph, CPGEdge, EdgeKind
from .schema import SSCKGEntity, SSCKGRelation, RelationType, RELATION_WEIGHTS

logger = logging.getLogger(__name__)

# Sink keywords that identify sensitive operations
_SINK_PATTERNS = re.compile(
    r"memcpy|strcpy|strcat|sprintf|recv|s7comm|coil_write|dma|firmware|"
    r"register_write|fwrite|system\(|exec\(|popen\(",
    re.I,
)
# Source keywords that identify user-controlled / network input
_SOURCE_PATTERNS = re.compile(
    r"recv|recvfrom|read\(|fread|socket|getenv|scanf|argv|"
    r"modbus_read|s7_recv|dnp3_recv",
    re.I,
)


def extract_relations(
    cpg: CPGraph,
    entity_map: dict[int, str],    # CPG node_id → entity_id
    entities: dict[str, SSCKGEntity],  # entity_id → entity
    nvd_cve_set: Optional[set[str]] = None,
    relation_weights: Optional[dict] = None,
) -> list[SSCKGRelation]:
    """
    Derive all SSCKG relations from CPG edges + NVD data.

    Parameters
    ----------
    cpg            : source CPG
    entity_map     : maps each CPG node_id to its parent entity_id
    entities       : entity registry (to look up behavior labels)
    nvd_cve_set    : set of CVE IDs whose CWEs match known patterns
    relation_weights : overrides for RELATION_WEIGHTS
    """
    weights = dict(RELATION_WEIGHTS)
    if relation_weights:
        for rt, w in relation_weights.items():
            if isinstance(rt, str):
                rt = RelationType(rt)
            weights[rt] = w

    relations: list[SSCKGRelation] = []
    seen: set[tuple[str, str, RelationType]] = set()

    def add(src_id: str, dst_id: str, rt: RelationType, evidence: str = "") -> None:
        key = (src_id, dst_id, rt)
        if key not in seen and src_id != dst_id:
            seen.add(key)
            relations.append(SSCKGRelation(
                src=src_id, dst=dst_id,
                relation_type=rt,
                weight=weights.get(rt, 0.5),
                evidence=evidence,
            ))

    # ── Structural & data-flow relations from CPG edges ───────────────────────
    for edge in cpg.edges:
        src_eid = entity_map.get(edge.src)
        dst_eid = entity_map.get(edge.dst)
        if src_eid is None or dst_eid is None:
            continue

        if edge.kind == EdgeKind.AST:
            rt = _ast_relation(cpg, edge)
        elif edge.kind == EdgeKind.PDG or edge.kind == EdgeKind.CDG:
            rt = _pdg_relation(cpg, edge)
        elif edge.kind == EdgeKind.CALL:
            rt = RelationType.CALLS
        else:
            continue

        add(src_eid, dst_eid, rt, evidence=edge.label)

    # ── Taint / reachability relations (Eq. 4) ────────────────────────────────
    source_eids: list[str] = []
    sink_eids:   list[str] = []

    for node in cpg.nodes:
        eid = entity_map.get(node.node_id)
        if eid is None:
            continue
        if _SOURCE_PATTERNS.search(node.code):
            source_eids.append(eid)
        if _SINK_PATTERNS.search(node.code):
            sink_eids.append(eid)

    for s_eid in set(source_eids):
        for d_eid in set(sink_eids):
            add(s_eid, d_eid, RelationType.TAINTS, evidence="data-flow-taint")

    # ── Vulnerability relations from NVD match ────────────────────────────────
    if nvd_cve_set:
        for entity in entities.values():
            for cve in entity.cve_matches:
                if cve in nvd_cve_set:
                    # Self-loop: entity is directly vulnerable
                    relations.append(SSCKGRelation(
                        src=entity.entity_id,
                        dst=entity.entity_id,
                        relation_type=RelationType.VULNERABLE_TO,
                        weight=weights[RelationType.VULNERABLE_TO],
                        evidence=cve,
                    ))

    logger.debug("Extracted %d relations from CPG (%d taint paths)",
                 len(relations), sum(1 for r in relations if r.relation_type == RelationType.TAINTS))
    return relations


def _ast_relation(cpg: CPGraph, edge: CPGEdge) -> RelationType:
    dst_node = cpg.get_node(edge.dst)
    if dst_node is None:
        return RelationType.DEPENDS_ON
    code = dst_node.code.lower()
    if "import" in code or "#include" in code or "require" in code:
        return RelationType.IMPORTS
    if dst_node.label in ("CALL", "METHOD_REF"):
        return RelationType.CALLS
    return RelationType.DEPENDS_ON


def _pdg_relation(cpg: CPGraph, edge: CPGEdge) -> RelationType:
    src_node = cpg.get_node(edge.src)
    dst_node = cpg.get_node(edge.dst)
    if src_node and dst_node:
        # Write if destination receives a value (assignment LHS)
        if "=" in dst_node.code and dst_node.label in ("IDENTIFIER", "FIELD_IDENTIFIER"):
            return RelationType.WRITES_TO
    return RelationType.READS_FROM
