"""
Galois Connection (α, γ) between concrete binary state space C and
abstract domain A  (§3.2, Equations 1-2).

In practice the concrete transition function F is opaque (stripped binary),
so this module provides:
  - GaloisConnection: wraps α and γ and enforces the soundness condition.
  - EVRTracker: accumulates per-sample violation flags → Empirical Violation Rate.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Callable, Optional

from .domain import AbstractDomain, get_domain


@dataclass
class AbstractState:
    """Result of applying  α  to a concrete binary fragment."""
    label: str           # node in A
    confidence: float    # model confidence [0, 1]
    tier: int            # 1 | 2 | 3
    source: str = ""     # which block / function this came from


class GaloisConnection:
    """
    Wraps the abstraction function  α  (LLM → label in A)
    and concretisation function  γ  (label → set of concrete behaviours).

    The core guarantee (Eq. 2):
        α(F(c)) ⊑ F♯(α(c))

    Since F is unknown, we check *empirical* soundness by comparing the
    LLM's predicted label against manually annotated ground-truth labels.
    """

    def __init__(self, domain: Optional[AbstractDomain] = None):
        self.domain = domain or get_domain()

    # ── abstraction function ──────────────────────────────────────────────────

    def alpha(
        self,
        predicted_label: str,
        confidence: float,
        source: str = "",
    ) -> AbstractState:
        """
        Apply α: map the LLM's string prediction to a validated DomainNode.
        Falls back to parent tier if label is unknown.
        """
        if predicted_label in self.domain:
            tier = self.domain.tier_of(predicted_label)
            return AbstractState(predicted_label, confidence, tier, source)

        # unknown label → over-approximate to parent tier
        parent = self.domain.parent_of(predicted_label)
        fallback = parent if parent else self.domain.top
        return AbstractState(fallback, confidence * 0.5, self.domain.tier_of(fallback), source)

    # ── concretisation function ───────────────────────────────────────────────

    def gamma(self, abstract_state: AbstractState) -> list[str]:
        """
        γ: return the set of Tier-3 risk labels that are ⊑ this abstract state.
        Represents all concrete behaviours covered by the abstraction.
        """
        label = abstract_state.label
        if self.domain.tier_of(label) == 3:
            return [label]
        # collect all Tier-3 descendants
        return self._descendants_tier3(label)

    def _descendants_tier3(self, label: str) -> list[str]:
        results: list[str] = []
        for child in self.domain.children_of(label):
            if self.domain.tier_of(child) == 3:
                results.append(child)
            else:
                results.extend(self._descendants_tier3(child))
        return results

    # ── soundness check ───────────────────────────────────────────────────────

    def is_sound(self, predicted: AbstractState, ground_truth: str) -> bool:
        """
        Return True if the prediction satisfies Eq. 2:
            ground_truth ⊑ predicted.label
        i.e. the predicted label covers (is coarser than or equal to) the truth.
        """
        return self.domain.leq(ground_truth, predicted.label)

    def violation_severity(self, predicted: AbstractState, ground_truth: str) -> float:
        """
        0.0 = no violation; 1.0 = complete miss (predicted at wrong branch).
        Severity = 1 - (1 / distance_in_join_steps).
        """
        if self.is_sound(predicted, ground_truth):
            return 0.0
        join = self.domain.join(predicted.label, ground_truth)
        # distance from predicted to LUB
        pred_ancs = self.domain._ancestors.get(predicted.label, [])
        dist = pred_ancs.index(join) if join in pred_ancs else len(pred_ancs)
        return min(1.0, dist / max(3, len(pred_ancs)))


class EVRTracker:
    """
    Accumulates per-sample soundness results to compute the
    Empirical Violation Rate (EVR) over a golden evaluation set.
    """

    def __init__(self):
        self.total = 0
        self.violations = 0

    def record(self, is_sound: bool) -> None:
        self.total += 1
        if not is_sound:
            self.violations += 1

    @property
    def evr(self) -> float:
        return self.violations / self.total if self.total > 0 else 0.0

    @property
    def alignment_rate(self) -> float:
        return 1.0 - self.evr

    def reset(self) -> None:
        self.total = 0
        self.violations = 0

    def __repr__(self) -> str:
        return (f"EVRTracker(total={self.total}, violations={self.violations}, "
                f"EVR={self.evr:.4f}, alignment={self.alignment_rate:.4f})")
