"""
Abstract Domain  A  — three-tier ICS security lattice (§3.2).

Loads from data/domain/ics_lattice.json and exposes:
  - DomainNode      : lattice node (tier, parent, CWE refs)
  - AbstractDomain  : the full lattice with partial-order helpers
"""

from __future__ import annotations
import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional

_DEFAULT_LATTICE = Path(__file__).parents[2] / "data" / "domain" / "ics_lattice.json"


@dataclass
class DomainNode:
    label: str
    tier: int                        # 0=top, 1=macro, 2=action, 3=risk
    parent: Optional[str]
    cwe: list[str] = field(default_factory=list)

    @property
    def is_top(self) -> bool:
        return self.tier == 0

    @property
    def is_risk_contextualized(self) -> bool:
        return self.tier == 3


class AbstractDomain:
    """
    ICS three-tier abstract lattice  A  with partial order ⊑.

    Partial order (containment hierarchy):
        Tier-3  ⊑  Tier-2  ⊑  Tier-1  ⊑  ⊤ (Unknown_Behavior)

    Over-approximation (labelling a coarser category) is safe;
    under-approximation (missing a risk context) is a violation.
    """

    def __init__(self, lattice_path: str | Path = _DEFAULT_LATTICE):
        with open(lattice_path) as f:
            data = json.load(f)
        self.top: str = data["top"]
        self._nodes: dict[str, DomainNode] = {}
        for n in data["nodes"]:
            self._nodes[n["id"]] = DomainNode(
                label=n["id"],
                tier=n["tier"],
                parent=n.get("parent"),
                cwe=n.get("cwe", []),
            )
        # pre-build ancestor cache
        self._ancestors: dict[str, list[str]] = {}
        for label in self._nodes:
            self._ancestors[label] = self._compute_ancestors(label)

    def _compute_ancestors(self, label: str) -> list[str]:
        path: list[str] = []
        current: Optional[str] = label
        while current is not None:
            path.append(current)
            node = self._nodes.get(current)
            current = node.parent if node else None
        return path  # label itself first, then parents up to top

    def leq(self, a: str, b: str) -> bool:
        """Return True if  a ⊑ b  (a is finer than or equal to b)."""
        return b in self._ancestors.get(a, [])

    def join(self, a: str, b: str) -> str:
        """Least upper bound (⊔) — lowest common ancestor."""
        b_ancestors = set(self._ancestors.get(b, []))
        for anc in self._ancestors.get(a, []):
            if anc in b_ancestors:
                return anc
        return self.top

    def tier_of(self, label: str) -> int:
        node = self._nodes.get(label)
        return node.tier if node else -1

    def parent_of(self, label: str) -> Optional[str]:
        node = self._nodes.get(label)
        return node.parent if node else None

    def children_of(self, label: str) -> list[str]:
        return [n.label for n in self._nodes.values() if n.parent == label]

    def tier1_labels(self) -> list[str]:
        return [n.label for n in self._nodes.values() if n.tier == 1]

    def tier2_labels(self) -> list[str]:
        return [n.label for n in self._nodes.values() if n.tier == 2]

    def tier3_labels(self) -> list[str]:
        return [n.label for n in self._nodes.values() if n.tier == 3]

    def all_labels(self) -> list[str]:
        return list(self._nodes.keys())

    def get(self, label: str) -> Optional[DomainNode]:
        return self._nodes.get(label)

    def cwe_for(self, label: str) -> list[str]:
        node = self._nodes.get(label)
        if node is None:
            return []
        if node.cwe:
            return node.cwe
        # propagate CWEs upward from risk-contextualized children
        cwes: set[str] = set()
        for child in self.children_of(label):
            cwes.update(self.cwe_for(child))
        return sorted(cwes)

    def soundness_check(self, predicted: str, ground_truth: str) -> bool:
        """
        Empirical soundness condition (Eq. 2):
            α(F(c)) ⊑ F♯(α(c))
        i.e. predicted must be a coarser or equal label than ground_truth.
        A violation occurs when predicted is strictly finer but incorrect.
        """
        return self.leq(ground_truth, predicted)

    def __len__(self) -> int:
        return len(self._nodes)

    def __contains__(self, label: str) -> bool:
        return label in self._nodes


# module-level singleton
_domain_instance: AbstractDomain | None = None


def get_domain(lattice_path: str | Path = _DEFAULT_LATTICE) -> AbstractDomain:
    global _domain_instance
    if _domain_instance is None:
        _domain_instance = AbstractDomain(lattice_path)
    return _domain_instance
