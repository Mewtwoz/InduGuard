"""
CPG Extractor — Module 1.

Drives Joern CPG server to extract Code Property Graphs from stripped
binaries (PE/ELF/firmware images).  Falls back to radare2 disassembly
when the Joern server is unavailable, producing a lightweight CPG from
the r2 IL graph.
"""

from __future__ import annotations
import json
import logging
import subprocess
import time
from pathlib import Path
from typing import Iterator

import requests

from .parser import parse_joern_response, CPGraph
from .schema import CPGNode, CPGEdge, EdgeKind

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Joern REST client
# ─────────────────────────────────────────────────────────────────────────────

class JoernClient:
    """Thin HTTP wrapper around the Joern cpgserver REST API."""

    def __init__(self, host: str = "localhost", port: int = 8080, timeout: int = 120):
        self.base_url = f"http://{host}:{port}"
        self.timeout = timeout

    def _post(self, endpoint: str, payload: dict) -> dict:
        resp = requests.post(
            f"{self.base_url}{endpoint}",
            json=payload,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()

    def is_alive(self) -> bool:
        try:
            requests.get(f"{self.base_url}/", timeout=3)
            return True
        except requests.RequestException:
            return False

    def create_cpg(self, binary_path: str) -> str:
        """Upload binary and trigger CPG generation; returns workspace ID."""
        result = self._post("/v1/cpg/create", {"inputPath": binary_path})
        workspace_id: str = result["workspaceId"]
        # Poll until ready
        for _ in range(60):
            status = self._post("/v1/cpg/status", {"workspaceId": workspace_id})
            if status.get("ready"):
                return workspace_id
            time.sleep(2)
        raise TimeoutError(f"Joern CPG creation timed out for {binary_path}")

    def query_function_cpg(self, workspace_id: str, function_name: str) -> dict:
        """Run a Joern traversal to extract nodes+edges for one function."""
        traversal = (
            f'cpg.method.nameExact("{function_name}")'
            f'.ast.l.map(n => Map("id" -> n.id, "label" -> n.label, '
            f'"properties" -> n.propertiesMap)).toJson'
        )
        return self._post("/v1/query", {
            "workspaceId": workspace_id,
            "query": traversal,
        })

    def list_functions(self, workspace_id: str) -> list[str]:
        result = self._post("/v1/query", {
            "workspaceId": workspace_id,
            "query": "cpg.method.name.l.toJson",
        })
        return json.loads(result.get("result", "[]"))

    def extract_all_functions(
        self, workspace_id: str
    ) -> Iterator[tuple[str, dict]]:
        for fn in self.list_functions(workspace_id):
            try:
                raw = self.query_function_cpg(workspace_id, fn)
                yield fn, raw
            except Exception as exc:
                logger.warning("Skipped function %s: %s", fn, exc)


# ─────────────────────────────────────────────────────────────────────────────
# Radare2 fallback extractor
# ─────────────────────────────────────────────────────────────────────────────

def _r2_extract_function(binary_path: str, function_addr: int, timeout: int = 30) -> dict:
    """
    Use radare2 to extract a lightweight CFG for a single function.
    Returns a dict compatible with parse_joern_response.
    """
    import r2pipe  # type: ignore
    r2 = r2pipe.open(binary_path, flags=["-2"])  # -2 suppresses banner
    try:
        r2.cmd("aaa")  # full analysis
        r2.cmd(f"s {hex(function_addr)}")
        agj = r2.cmdj("agj")  # control-flow graph as JSON
    finally:
        r2.quit()

    nodes: list[dict] = []
    edges: list[dict] = []
    node_id = 0
    addr_to_id: dict[int, int] = {}

    for block in (agj or []):
        nid = node_id
        addr_to_id[block["offset"]] = nid
        nodes.append({
            "id": nid,
            "label": "BLOCK",
            "properties": {
                "CODE": block.get("disasm", ""),
                "LINE_NUMBER": block["offset"],
            },
        })
        node_id += 1

    for block in (agj or []):
        src = addr_to_id[block["offset"]]
        for jump in block.get("jump", []):
            if jump in addr_to_id:
                edges.append({"src": src, "dst": addr_to_id[jump], "label": "CFG"})
        for fail in block.get("fail", []):
            if fail in addr_to_id:
                edges.append({"src": src, "dst": addr_to_id[fail], "label": "CFG"})

    return {"nodes": nodes, "edges": edges}


# ─────────────────────────────────────────────────────────────────────────────
# Main extractor
# ─────────────────────────────────────────────────────────────────────────────

class CPGExtractor:
    """
    High-level extractor: tries Joern first, falls back to radare2.

    Usage
    -----
    extractor = CPGExtractor.from_config(cfg)
    cpgs = list(extractor.extract(binary_path))
    """

    def __init__(
        self,
        joern_host: str = "localhost",
        joern_port: int = 8080,
        joern_timeout: int = 120,
        max_nodes: int = 200_000,
        r2_timeout: int = 30,
    ):
        self.joern = JoernClient(joern_host, joern_port, joern_timeout)
        self.max_nodes = max_nodes
        self.r2_timeout = r2_timeout

    @classmethod
    def from_config(cls, cfg: dict) -> "CPGExtractor":
        c = cfg.get("cpg", {})
        return cls(
            joern_host=c.get("joern_host", "localhost"),
            joern_port=c.get("joern_port", 8080),
            joern_timeout=c.get("joern_timeout", 120),
            max_nodes=c.get("max_nodes", 200_000),
            r2_timeout=c.get("r2_timeout", 30),
        )

    def extract(self, binary_path: str) -> Iterator[CPGraph]:
        """Yield one CPGraph per function in the binary."""
        path = Path(binary_path)
        if not path.exists():
            raise FileNotFoundError(binary_path)

        if self.joern.is_alive():
            yield from self._extract_via_joern(binary_path)
        else:
            logger.warning("Joern unavailable — falling back to radare2 for %s", binary_path)
            yield from self._extract_via_r2(binary_path)

    def _extract_via_joern(self, binary_path: str) -> Iterator[CPGraph]:
        wid = self.joern.create_cpg(binary_path)
        for fn_name, raw in self.joern.extract_all_functions(wid):
            cpg = parse_joern_response(raw, binary_path, fn_name)
            if cpg.node_count > self.max_nodes:
                logger.warning("Skipping %s::%s — %d nodes exceeds limit",
                               binary_path, fn_name, cpg.node_count)
                continue
            yield cpg

    def _extract_via_r2(self, binary_path: str) -> Iterator[CPGraph]:
        try:
            import r2pipe  # type: ignore
        except ImportError:
            raise RuntimeError("Neither Joern nor r2pipe is available. "
                               "Install radare2 + r2pipe as fallback.")
        import r2pipe
        r2 = r2pipe.open(binary_path, flags=["-2"])
        try:
            r2.cmd("aaa")
            functions = r2.cmdj("aflj") or []
        finally:
            r2.quit()

        for fn in functions:
            raw = _r2_extract_function(binary_path, fn["offset"], self.r2_timeout)
            cpg = parse_joern_response(raw, binary_path, fn.get("name", hex(fn["offset"])))
            yield cpg
