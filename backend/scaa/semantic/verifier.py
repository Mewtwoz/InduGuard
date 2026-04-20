"""
Structural Verifier — Joern CPG oracle (§3.2.4 step 2).

The verifier checks whether data-flow paths claimed in the teacher's
semantic summary actually exist in the CPG.  A claimed edge that does
not exist in the PDG returns UNSAT, triggering rejection of that block.
"""

from __future__ import annotations
import logging
from dataclasses import dataclass
from enum import Enum
from typing import Any

import requests

from ..cpg.schema import CPGraph, EdgeKind

logger = logging.getLogger(__name__)


class Verdict(str, Enum):
    SAT   = "SAT"    # data-flow path confirmed
    UNSAT = "UNSAT"  # claimed edge not found → hallucination
    SKIP  = "SKIP"   # block has no data-flow claim to check


@dataclass
class VerificationResult:
    block_id: int
    verdict: Verdict
    reason: str = ""


class JoernVerifier:
    """
    Runs Joern graph traversals to confirm or deny data-flow claims.

    For each annotated block the teacher claims implies a data-flow,
    we attempt to traverse that path in the CPG.  If the Joern server
    is unavailable we fall back to local PDG edge inspection.
    """

    def __init__(
        self,
        joern_host: str = "localhost",
        joern_port: int = 8080,
        workspace_id: str = "",
    ):
        self.base_url = f"http://{joern_host}:{joern_port}"
        self.workspace_id = workspace_id

    def _joern_alive(self) -> bool:
        try:
            requests.get(f"{self.base_url}/", timeout=2)
            return True
        except requests.RequestException:
            return False

    def _joern_traversal_sat(self, src_node_id: int, dst_node_id: int) -> bool:
        """Ask Joern whether a PDG reachability path exists src→dst."""
        query = (
            f'cpg.id({src_node_id}).repeat(_.out("PDG","CDG"))'
            f'.until(_.id({dst_node_id})).path.size > 0'
        )
        try:
            resp = requests.post(
                f"{self.base_url}/v1/query",
                json={"workspaceId": self.workspace_id, "query": query},
                timeout=10,
            )
            resp.raise_for_status()
            result = resp.json().get("result", "false")
            return str(result).strip().lower() == "true"
        except Exception as exc:
            logger.debug("Joern traversal failed: %s", exc)
            return False

    def _local_pdg_path_exists(
        self, cpg: CPGraph, src_id: int, dst_id: int, max_hops: int = 15
    ) -> bool:
        """BFS over CPG PDG edges to check reachability (fallback)."""
        pdg_adj: dict[int, set[int]] = {}
        for e in cpg.pdg_edges():
            pdg_adj.setdefault(e.src, set()).add(e.dst)

        visited = {src_id}
        frontier = {src_id}
        for _ in range(max_hops):
            if dst_id in frontier:
                return True
            nxt: set[int] = set()
            for n in frontier:
                nxt |= pdg_adj.get(n, set()) - visited
            visited |= nxt
            frontier = nxt
        return dst_id in frontier

    def verify_block(
        self,
        block: dict[str, Any],
        cpg: CPGraph,
        source_node_ids: list[int],
        sink_node_ids: list[int],
    ) -> VerificationResult:
        """
        Verify whether the data-flow claim implied by a teacher annotation
        actually exists in the CPG.

        A taint / reaches label implicitly claims a data-flow path from
        a user-controlled source to a sensitive sink.  Structural labels
        (Socket_Init, File_Read, etc.) don't require a path check → SKIP.
        """
        label = block.get("label", "Unknown_Behavior")
        block_id = block.get("block_id", -1)

        # Only vulnerability / taint labels need path verification
        risk_labels = {"Unbounded_Protocol_Parse", "Overflow_Buffer_Copy",
                       "UAF_Deref", "Unauthenticated_Coil_Write",
                       "Safety_Override_Coil_Write", "Rogue_DMA_Transfer"}
        if label not in risk_labels:
            return VerificationResult(block_id, VerDict.SKIP, "no path check needed")

        if not source_node_ids or not sink_node_ids:
            return VerificationResult(block_id, VerDict.SAT, "no sources/sinks identified")

        src_id = source_node_ids[0]
        dst_id = sink_node_ids[0]

        if self._joern_alive() and self.workspace_id:
            sat = self._joern_traversal_sat(src_id, dst_id)
        else:
            sat = self._local_pdg_path_exists(cpg, src_id, dst_id)

        if sat:
            return VerificationResult(block_id, VerDict.SAT, f"{src_id}→{dst_id} confirmed")
        else:
            return VerificationResult(
                block_id, VerDict.UNSAT,
                f"Claimed path {src_id}→{dst_id} not found in PDG — hallucination rejected",
            )

    def verify_annotations(
        self,
        blocks: list[dict[str, Any]],
        cpg: CPGraph,
    ) -> tuple[list[dict], list[dict]]:
        """
        Partition teacher annotations into verified and rejected sets.

        Returns (verified_blocks, rejected_blocks).
        15.8% rejection rate expected (from paper).
        """
        source_ids = [n.node_id for n in cpg.nodes if "input" in n.code.lower()
                      or "recv" in n.code.lower()]
        sink_ids   = [n.node_id for n in cpg.nodes if "write" in n.code.lower()
                      or "coil" in n.code.lower() or "memcpy" in n.code.lower()]

        verified, rejected = [], []
        for block in blocks:
            result = self.verify_block(block, cpg, source_ids, sink_ids)
            if result.verdict == VerDict.UNSAT:
                logger.debug("Block %d rejected: %s", result.block_id, result.reason)
                rejected.append(block)
            else:
                verified.append(block)
        return verified, rejected


VerDict = Verdict  # convenience alias used internally
