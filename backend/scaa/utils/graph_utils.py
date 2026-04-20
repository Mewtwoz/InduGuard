"""Shared graph utilities used across modules."""

from __future__ import annotations
from collections import deque
from typing import Any

import networkx as nx


def bfs_shortest_paths(
    G: nx.DiGraph | nx.MultiDiGraph,
    max_dist: int = 20,
) -> dict[Any, dict[Any, int]]:
    """
    All-pairs BFS shortest path distances, capped at max_dist.
    Returns {src: {dst: distance}}.
    """
    result: dict[Any, dict[Any, int]] = {}
    for src in G.nodes:
        dist: dict[Any, int] = {src: 0}
        queue: deque = deque([src])
        while queue:
            u = queue.popleft()
            d = dist[u]
            if d >= max_dist:
                continue
            for v in G.successors(u):
                if v not in dist:
                    dist[v] = d + 1
                    queue.append(v)
        result[src] = dist
    return result


def topological_risk_sort(
    G: nx.DiGraph,
    risk_attr: str = "composite_risk",
) -> list[Any]:
    """
    Return nodes sorted by composite risk (descending) within topological order.
    Falls back to risk-only sort if the graph has cycles.
    """
    try:
        topo = list(nx.topological_sort(G))
    except nx.NetworkXUnfeasible:
        topo = list(G.nodes)

    return sorted(topo, key=lambda n: G.nodes[n].get(risk_attr, 0.0), reverse=True)


def extract_taint_subgraph(G: nx.DiGraph, source: Any, max_hops: int = 10) -> nx.DiGraph:
    """
    Extract the forward taint slice from a source node.
    Only follows 'taints' and 'reaches' labelled edges.
    """
    taint_edges = {
        (u, v)
        for u, v, d in G.edges(data=True)
        if d.get("type") in ("taints", "reaches")
    }
    taint_G = nx.DiGraph()
    taint_G.add_nodes_from(G.nodes(data=True))
    taint_G.add_edges_from(
        (u, v, d) for u, v, d in G.edges(data=True) if (u, v) in taint_edges
    )

    reachable = nx.single_source_shortest_path_length(
        taint_G, source, cutoff=max_hops
    )
    return taint_G.subgraph(reachable.keys()).copy()


def graph_to_adjacency_tensor(G: nx.DiGraph):
    """
    Convert a NetworkX DiGraph to a dense adjacency matrix (numpy).
    Returns (A, node_list) where A[i, j] = edge weight or 0.
    """
    import numpy as np

    nodes = list(G.nodes)
    idx = {n: i for i, n in enumerate(nodes)}
    n = len(nodes)
    A = np.zeros((n, n), dtype=np.float32)
    for u, v, d in G.edges(data=True):
        A[idx[u], idx[v]] = d.get("weight", 1.0)
    return A, nodes


def merge_graphs(graphs: list[nx.DiGraph]) -> nx.DiGraph:
    """Union-merge a list of DiGraphs into one, keeping all nodes and edges."""
    merged = nx.DiGraph()
    for G in graphs:
        merged.add_nodes_from(G.nodes(data=True))
        merged.add_edges_from(G.edges(data=True))
    return merged
