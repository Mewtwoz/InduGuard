"""Tests for Module 5 — APT Fingerprinting."""

import numpy as np
import pytest

from scaa.apt.fingerprint import APTFingerprint, SEED_FINGERPRINTS
from scaa.apt.repository import FingerprintRepository
from scaa.apt.similarity import compute_similarity, batch_similarity, SimilarityResult
from scaa.apt.detector import APTDetector, APTAlert


# ── Fingerprint ───────────────────────────────────────────────────────────────

def test_fingerprint_from_dict():
    raw = dict(SEED_FINGERPRINTS[0])
    fp = APTFingerprint.from_dict(raw)
    assert fp.apt_id == "stuxnet_s7comm"
    assert fp.family == "Stuxnet"
    assert len(fp.entity_ids) == 4


def test_fingerprint_is_ready_without_embeddings():
    raw = dict(SEED_FINGERPRINTS[0])
    fp = APTFingerprint.from_dict(raw)
    assert not fp.is_ready()


def test_fingerprint_is_ready_with_embeddings():
    fp = APTFingerprint(
        apt_id="test", family="Test", description="",
        entity_ids=["a", "b"],
        embeddings=np.random.randn(2, 64).astype(np.float32),
    )
    assert fp.is_ready()


def test_fingerprint_save_load(tmp_path):
    fp = APTFingerprint(
        apt_id="save_test", family="FamilyX", description="desc",
        entity_ids=["e0", "e1"],
        embeddings=np.eye(2, dtype=np.float32),
    )
    path = fp.save(tmp_path)
    loaded = APTFingerprint.load(path)
    assert loaded.apt_id == "save_test"
    assert loaded.embeddings is not None
    assert loaded.embeddings.shape == (2, 2)


# ── Repository ────────────────────────────────────────────────────────────────

def test_repo_seeds_on_empty(seed_repo):
    assert len(seed_repo) == len(SEED_FINGERPRINTS)


def test_repo_get(seed_repo):
    fp = seed_repo.get("stuxnet_s7comm")
    assert fp is not None
    assert fp.family == "Stuxnet"


def test_repo_delete(seed_repo):
    seed_repo.delete("stuxnet_s7comm")
    assert seed_repo.get("stuxnet_s7comm") is None


def test_repo_ready_empty_when_no_embeddings(seed_repo):
    # Seed fingerprints have no embeddings yet
    assert len(seed_repo.ready()) == 0


# ── Similarity ────────────────────────────────────────────────────────────────

def test_similarity_identical():
    emb = np.random.randn(5, 64).astype(np.float32)
    sim = compute_similarity(emb, emb)
    assert abs(sim - 1.0) < 1e-4   # cosine of identical unit vectors = 1


def test_similarity_orthogonal():
    apt = np.zeros((3, 4), dtype=np.float32)
    tgt = np.zeros((3, 4), dtype=np.float32)
    apt[0, 0] = 1.0
    tgt[0, 1] = 1.0   # orthogonal to apt
    sim = compute_similarity(tgt, apt)
    assert sim < 0.1


def test_similarity_empty_apt():
    tgt = np.random.randn(5, 16).astype(np.float32)
    sim = compute_similarity(tgt, np.zeros((0, 16), dtype=np.float32))
    assert sim == 0.0


def test_batch_similarity_sorted():
    target = np.random.randn(8, 32).astype(np.float32)
    fps = []
    for i in range(3):
        fps.append(APTFingerprint(
            apt_id=f"fp{i}", family=f"Family{i}", description="",
            entity_ids=["x"],
            embeddings=np.random.randn(4, 32).astype(np.float32),
        ))
    results = batch_similarity(target, fps)
    sims = [r.similarity for r in results]
    assert sims == sorted(sims, reverse=True)


# ── Detector ──────────────────────────────────────────────────────────────────

def test_detector_no_alerts_below_tau(seed_repo):
    # Inject embeddings into seed fingerprints so detect() runs
    for fp in seed_repo.all():
        fp.embeddings = np.zeros((len(fp.entity_ids), 32), dtype=np.float32)
    detector = APTDetector(repository=seed_repo, tau_apt=0.99)
    target = np.zeros((10, 32), dtype=np.float32)
    alerts = detector.detect("test.elf", target)
    assert len(alerts) == 0


def test_detector_alert_triggered():
    from scaa.apt.repository import FingerprintRepository

    import tempfile, os
    with tempfile.TemporaryDirectory() as tmp:
        repo = FingerprintRepository(tmp)
        # Add a fingerprint whose embedding matches the target perfectly
        emb = np.ones((3, 16), dtype=np.float32)
        fp  = APTFingerprint("match_fp", "TestAPT", "desc",
                             entity_ids=["a", "b", "c"], embeddings=emb)
        repo.save(fp)

        detector = APTDetector(repository=repo, tau_apt=0.80)
        target   = np.ones((5, 16), dtype=np.float32)   # identical → sim ≈ 1.0
        alerts   = detector.detect("firmware.elf", target)
        assert len(alerts) >= 1
        assert alerts[0].family == "TestAPT"
        assert alerts[0].severity in ("high", "medium", "low")


def test_youden_calibration():
    repo = FingerprintRepository.__new__(FingerprintRepository)
    repo._store = {}
    detector = APTDetector(repository=repo, tau_apt=0.5, fpr_budget=0.05)

    sims   = [0.9, 0.8, 0.3, 0.2, 0.85, 0.1]
    labels = [1,   1,   0,   0,   1,    0  ]
    tau    = detector.calibrate_threshold(sims, labels)
    assert 0.0 <= tau <= 1.0
