"""Tests for Module 2 — Semantic Lifting."""

import pytest
from scaa.semantic.domain import AbstractDomain, get_domain
from scaa.semantic.galois import GaloisConnection, EVRTracker, AbstractState


# ── Abstract Domain ───────────────────────────────────────────────────────────

def test_domain_loads(domain):
    assert len(domain) > 50
    assert "Network" in domain
    assert "Overflow_Buffer_Copy" in domain


def test_domain_tier(domain):
    assert domain.tier_of("Network") == 1
    assert domain.tier_of("Buffer_Copy") == 2
    assert domain.tier_of("Overflow_Buffer_Copy") == 3
    assert domain.tier_of("Unknown_Behavior") == 0


def test_domain_parent(domain):
    assert domain.parent_of("Buffer_Copy") == "Memory"
    assert domain.parent_of("Overflow_Buffer_Copy") == "Buffer_Copy"
    assert domain.parent_of("Memory") == "Unknown_Behavior"


def test_domain_leq(domain):
    # Overflow_Buffer_Copy ⊑ Buffer_Copy ⊑ Memory ⊑ Unknown_Behavior
    assert domain.leq("Overflow_Buffer_Copy", "Buffer_Copy")
    assert domain.leq("Overflow_Buffer_Copy", "Memory")
    assert domain.leq("Overflow_Buffer_Copy", "Unknown_Behavior")
    assert domain.leq("Buffer_Copy", "Memory")
    # Not the other way
    assert not domain.leq("Memory", "Buffer_Copy")


def test_domain_join(domain):
    # LUB of two Tier-3 siblings should be their shared Tier-2 parent
    join = domain.join("Overflow_Buffer_Copy", "Off_By_One_Copy")
    assert join == "Buffer_Copy"


def test_domain_cwe(domain):
    cwes = domain.cwe_for("Overflow_Buffer_Copy")
    assert "CWE-120" in cwes or "CWE-121" in cwes


def test_tier3_labels_count(domain):
    assert len(domain.tier3_labels()) == 43


# ── Galois Connection ─────────────────────────────────────────────────────────

def test_alpha_valid_label(domain):
    gc = GaloisConnection(domain)
    state = gc.alpha("Buffer_Copy", 0.9)
    assert state.label == "Buffer_Copy"
    assert state.tier == 2


def test_alpha_unknown_label_coerced(domain):
    gc = GaloisConnection(domain)
    state = gc.alpha("NonExistentLabel", 0.8)
    # Should fall back to top or parent
    assert state.label in domain


def test_gamma_tier3(domain):
    gc = GaloisConnection(domain)
    state = AbstractState("Overflow_Buffer_Copy", 0.9, 3)
    conc = gc.gamma(state)
    assert conc == ["Overflow_Buffer_Copy"]


def test_gamma_tier2_returns_children(domain):
    gc = GaloisConnection(domain)
    state = AbstractState("Buffer_Copy", 0.8, 2)
    conc = gc.gamma(state)
    assert "Overflow_Buffer_Copy" in conc
    assert "Off_By_One_Copy" in conc


def test_soundness_pass(domain):
    gc = GaloisConnection(domain)
    pred = gc.alpha("Buffer_Copy", 0.8)
    assert gc.is_sound(pred, "Overflow_Buffer_Copy")


def test_soundness_fail(domain):
    gc = GaloisConnection(domain)
    pred = gc.alpha("Network", 0.8)
    assert not gc.is_sound(pred, "Overflow_Buffer_Copy")


# ── EVR Tracker ───────────────────────────────────────────────────────────────

def test_evr_tracker():
    tracker = EVRTracker()
    for _ in range(942):
        tracker.record(True)
    for _ in range(58):
        tracker.record(False)
    assert abs(tracker.evr - 0.058) < 0.001
    assert tracker.total == 1000
