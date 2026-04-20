"""
APT Fingerprint Repository — load, save, and manage the fingerprint store (§3.5.1).

Fingerprints are stored as JSON files in the configured directory.
On first run, seed fingerprints are written if the directory is empty.
"""

from __future__ import annotations
import json
import logging
from pathlib import Path
from typing import Iterator, Optional

from .fingerprint import APTFingerprint, SEED_FINGERPRINTS

logger = logging.getLogger(__name__)


class FingerprintRepository:
    """
    Persistent store for APT fingerprints.

    Usage
    -----
    repo = FingerprintRepository("data/apt_fingerprints/")
    repo.load_all()
    fp = repo.get("stuxnet_s7comm")
    repo.save(new_fp)
    """

    def __init__(self, directory: str = "data/apt_fingerprints/"):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self._store: dict[str, APTFingerprint] = {}

    def load_all(self) -> int:
        """Load all .json fingerprint files from the directory."""
        count = 0
        for path in self.directory.glob("*.json"):
            try:
                fp = APTFingerprint.load(path)
                self._store[fp.apt_id] = fp
                count += 1
            except Exception as exc:
                logger.warning("Failed to load fingerprint %s: %s", path, exc)

        if count == 0:
            logger.info("No fingerprints found — initialising with seed fingerprints.")
            self._seed()
            count = len(self._store)

        logger.info("Loaded %d APT fingerprints from %s", count, self.directory)
        return count

    def _seed(self) -> None:
        """Write the built-in seed fingerprints to disk."""
        for raw in SEED_FINGERPRINTS:
            fp = APTFingerprint.from_dict(dict(raw))
            self.save(fp)

    def save(self, fingerprint: APTFingerprint) -> None:
        self._store[fingerprint.apt_id] = fingerprint
        fingerprint.save(self.directory)
        logger.debug("Saved fingerprint '%s'", fingerprint.apt_id)

    def get(self, apt_id: str) -> Optional[APTFingerprint]:
        return self._store.get(apt_id)

    def all(self) -> list[APTFingerprint]:
        return list(self._store.values())

    def ready(self) -> list[APTFingerprint]:
        """Return only fingerprints that have computed embeddings."""
        return [fp for fp in self._store.values() if fp.is_ready()]

    def delete(self, apt_id: str) -> bool:
        if apt_id not in self._store:
            return False
        del self._store[apt_id]
        fp_path = self.directory / f"{apt_id}.json"
        if fp_path.exists():
            fp_path.unlink()
        return True

    def __len__(self) -> int:
        return len(self._store)

    def __iter__(self) -> Iterator[APTFingerprint]:
        return iter(self._store.values())

    def populate_embeddings(
        self,
        graphormer_fn,        # callable: SSCKGraph → (N, D) numpy embeddings
        ssckg_map: dict,      # apt_id → SSCKGraph (pre-built from known malware)
    ) -> int:
        """
        Run Graphormer on each known-malware SSCKG and store resulting embeddings.
        This is the 'SSCKG Generation' step from §3.5.1.

        Returns the number of fingerprints updated.
        """
        updated = 0
        for apt_id, ssckg in ssckg_map.items():
            fp = self._store.get(apt_id)
            if fp is None:
                logger.warning("No fingerprint entry for '%s' — skipping.", apt_id)
                continue
            embeddings = graphormer_fn(ssckg)  # (N, D)
            fp.embeddings = embeddings
            self.save(fp)
            updated += 1
        logger.info("Updated embeddings for %d fingerprints.", updated)
        return updated
