"""
APT Detector — threshold determination and alert generation (§3.5.3).

Threshold τ_apt is determined empirically via grid search on the
validation set, maximising Youden's J statistic (J = TPR - FPR)
subject to FPR ≤ 5%.
"""

from __future__ import annotations
import logging
from dataclasses import dataclass, field
from typing import Optional

import numpy as np

from .repository import FingerprintRepository
from .similarity import SimilarityResult, batch_similarity

logger = logging.getLogger(__name__)


@dataclass
class APTAlert:
    """Issued when Sim > τ_apt."""
    binary_path: str
    apt_id: str
    family: str
    severity: str          # "high" | "medium" | "low"
    similarity: float
    tau_apt: float
    matched_pairs: list[tuple[int, int, float]] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    def __str__(self) -> str:
        return (
            f"[{self.severity.upper()}] APT Alert — {self.family} "
            f"(similarity={self.similarity:.3f} > τ={self.tau_apt:.3f}) "
            f"in {self.binary_path}"
        )


class APTDetector:
    """
    Detects APT behavioural fingerprint matches in a target binary's SSCKG.

    Usage
    -----
    detector = APTDetector.from_config(cfg, repo)
    alerts = detector.detect(binary_path, target_embeddings)
    """

    def __init__(
        self,
        repository: FingerprintRepository,
        tau_apt: float = 0.72,
        fpr_budget: float = 0.05,
        severity_map: Optional[dict[str, float]] = None,
    ):
        self.repository = repository
        self.tau_apt = tau_apt
        self.fpr_budget = fpr_budget
        self.severity_map = severity_map or {
            "high": 0.85,
            "medium": 0.72,
            "low": 0.60,
        }

    @classmethod
    def from_config(cls, cfg: dict, repository: FingerprintRepository) -> "APTDetector":
        apt_cfg = cfg.get("apt", {})
        return cls(
            repository=repository,
            tau_apt=apt_cfg.get("tau_apt", 0.72),
            fpr_budget=apt_cfg.get("fpr_budget", 0.05),
            severity_map=apt_cfg.get("alert_severity_map"),
        )

    # ── detection ─────────────────────────────────────────────────────────────

    def detect(
        self,
        binary_path: str,
        target_embeddings: np.ndarray,   # (N_target, D)
    ) -> list[APTAlert]:
        """
        Run Eq. 9 against all ready fingerprints and emit alerts above τ_apt.
        """
        ready_fps = self.repository.ready()
        if not ready_fps:
            logger.warning("No fingerprints with computed embeddings — run populate_embeddings first.")
            return []

        results = batch_similarity(target_embeddings, ready_fps)
        alerts: list[APTAlert] = []
        for result in results:
            if result.similarity >= self.tau_apt:
                severity = self._severity(result.similarity)
                alert = APTAlert(
                    binary_path=binary_path,
                    apt_id=result.apt_id,
                    family=result.family,
                    severity=severity,
                    similarity=result.similarity,
                    tau_apt=self.tau_apt,
                    matched_pairs=result.matched_pairs,
                )
                alerts.append(alert)
                logger.warning("%s", alert)

        return alerts

    def _severity(self, sim: float) -> str:
        if sim >= self.severity_map.get("high", 0.85):
            return "high"
        if sim >= self.severity_map.get("medium", 0.72):
            return "medium"
        return "low"

    # ── threshold calibration (Youden's J) ────────────────────────────────────

    def calibrate_threshold(
        self,
        val_similarities: list[float],  # similarity scores for val set
        val_labels: list[int],          # 1 = APT, 0 = benign
        n_grid: int = 100,
    ) -> float:
        """
        Grid search τ_apt to maximise Youden's J = TPR - FPR,
        subject to FPR ≤ fpr_budget.

        Updates self.tau_apt and returns the new value.
        """
        sims = np.array(val_similarities)
        labels = np.array(val_labels)
        thresholds = np.linspace(sims.min(), sims.max(), n_grid)

        best_tau, best_j = 0.5, -1.0
        for tau in thresholds:
            preds = (sims >= tau).astype(int)
            tp = ((preds == 1) & (labels == 1)).sum()
            fp = ((preds == 1) & (labels == 0)).sum()
            fn = ((preds == 0) & (labels == 1)).sum()
            tn = ((preds == 0) & (labels == 0)).sum()

            tpr = tp / max(tp + fn, 1)
            fpr = fp / max(fp + tn, 1)

            if fpr > self.fpr_budget:
                continue  # FPR constraint

            j = tpr - fpr
            if j > best_j:
                best_j = j
                best_tau = float(tau)

        logger.info(
            "Calibrated τ_apt=%.4f  (Youden's J=%.4f, FPR budget=%.2f)",
            best_tau, best_j, self.fpr_budget,
        )
        self.tau_apt = best_tau
        return best_tau

    def roc_points(
        self,
        val_similarities: list[float],
        val_labels: list[int],
        n_grid: int = 200,
    ) -> tuple[list[float], list[float], list[float]]:
        """Return (fpr_list, tpr_list, threshold_list) for ROC curve plotting."""
        sims = np.array(val_similarities)
        labels = np.array(val_labels)
        fprs, tprs, taus = [], [], []
        for tau in np.linspace(0, 1, n_grid):
            preds = (sims >= tau).astype(int)
            tp = ((preds == 1) & (labels == 1)).sum()
            fp = ((preds == 1) & (labels == 0)).sum()
            fn = ((preds == 0) & (labels == 1)).sum()
            tn = ((preds == 0) & (labels == 0)).sum()
            fprs.append(fp / max(fp + tn, 1))
            tprs.append(tp / max(tp + fn, 1))
            taus.append(float(tau))
        return fprs, tprs, taus
