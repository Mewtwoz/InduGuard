"""Tests for Module 3 — SSCKG Construction."""

import pytest
from scaa.ssckg.schema import (
    SSCKGEntity, SSCKGRelation, SSCKGraph,
    RelationType, RELATION_WEIGHTS,
)
from scaa.ssckg.entity_elevation import structural_collapse, semantic_cluster
from scaa.ssckg.relation_extraction import extract_relations
from scaa.ssckg.transformer import SSCKGTransformer


# ── Schema ────────────────────────────────────────────────────────────────────

def test_relation_weights_defined():
    for rt in RelationType:
        assert rt in RELATION_WEIGHTS
        assert 0.0 <= RELATION_WEIGHTS[rt] <= 1.0


def test_ssckg_graph_construction():
    g = SSCKGraph(binary_path="test.elf")
    e = SSCKGEntity("e0", "Recv_Block", "Raw_Recv", 2, [1, 2])
    g.entities.append(e)
    g.build_index()
    assert g.get_entity("e0") is not None
    assert g.entity_count == 1


def test_ssckg_to_networkx(tiny_ssckg):
    G = tiny_ssckg.to_networkx()
    assert G.number_of_nodes() == tiny_ssckg.entity_count


# ── Entity Elevation ──────────────────────────────────────────────────────────

def test_structural_collapse_produces_entities(tiny_cpg, tiny_annotated):
    entities = structural_collapse(tiny_cpg, tiny_annotated)
    assert len(entities) >= 1
    for e in entities:
        assert e.entity_id != ""
        assert e.behavior_label != ""


def test_entity_source_nodes_coverage(tiny_cpg, tiny_annotated):
    entities = structural_collapse(tiny_cpg, tiny_annotated)
    all_nodes = {nid for e in entities for nid in e.source_nodes}
    cpg_node_ids = {n.node_id for n in tiny_cpg.nodes}
    # All CPG nodes should appear in at least one entity
    assert cpg_node_ids.issubset(all_nodes)


def test_semantic_cluster_no_crash(tiny_cpg, tiny_annotated):
    entities = structural_collapse(tiny_cpg, tiny_annotated)
    # DBSCAN may skip if sentence-transformers not installed — should not raise
    try:
        merged = semantic_cluster(entities, eps=0.30, min_samples=2)
        assert len(merged) >= 1
    except RuntimeError:
        pytest.skip("sentence-transformers not installed")


# ── Relation Extraction ───────────────────────────────────────────────────────

def test_relation_extraction(tiny_cpg, tiny_annotated):
    entities = structural_collapse(tiny_cpg, tiny_annotated)
    entity_dict = {e.entity_id: e for e in entities}
    node_to_entity = {nid: e.entity_id for e in entities for nid in e.source_nodes}

    relations = extract_relations(
        cpg=tiny_cpg,
        entity_map=node_to_entity,
        entities=entity_dict,
    )
    assert isinstance(relations, list)
    # The CPG has recv→memcpy PDG edge → should produce at least one taint relation
    taint_rels = [r for r in relations if r.relation_type == RelationType.TAINTS]
    assert len(taint_rels) >= 1


# ── Full Transformer Φ ────────────────────────────────────────────────────────

def test_transformer_output_types(tiny_ssckg):
    assert isinstance(tiny_ssckg, SSCKGraph)
    assert tiny_ssckg.entity_count >= 1
    assert tiny_ssckg.relation_count >= 0


def test_transformer_compression_ratio(tiny_cpg, tiny_ssckg):
    # SSCKG should have fewer nodes than CPG (compression property of Φ)
    assert tiny_ssckg.entity_count <= tiny_cpg.node_count


def test_transformer_taint_paths(tiny_ssckg):
    taint_paths = tiny_ssckg.taint_paths()
    # recv→memcpy taint path must be detected
    assert len(taint_paths) >= 1
