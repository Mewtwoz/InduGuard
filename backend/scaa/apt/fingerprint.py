"""
APT Fingerprint data model (§3.5.1).

An APT fingerprint is an expert-pruned SSCKG subgraph representing the
core malicious behavioural pattern of a known threat actor / malware family.

Examples: Stuxnet (s7comm DLL injection), Triton (safety PLC bypass), HAVEX.
"""

from __future__ import annotations
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import numpy as np


@dataclass
class APTFingerprint:
    """
    Compact representation of a known APT behavioural pattern.

    Fields
    ------
    apt_id     : unique identifier (e.g. "stuxnet_s7comm")
    family     : malware family name
    description: human-readable description
    entity_ids : ordered list of entity IDs in the pruned SSCKG subgraph
    embeddings : (M, D) numpy array of Graphormer embeddings for each entity
    relations  : list of (src_idx, dst_idx, relation_type) within the subgraph
    metadata   : MITRE ATT&CK technique IDs, CVE references, etc.
    """
    apt_id:      str
    family:      str
    description: str
    entity_ids:  list[str] = field(default_factory=list)
    embeddings:  Optional[np.ndarray] = field(default=None, repr=False)
    relations:   list[tuple[int, int, str]] = field(default_factory=list)
    metadata:    dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if self.embeddings is not None:
            self.embeddings = np.asarray(self.embeddings, dtype=np.float32)

    @property
    def num_entities(self) -> int:
        return len(self.entity_ids)

    def is_ready(self) -> bool:
        """True if embeddings have been computed and stored."""
        return (
            self.embeddings is not None
            and self.embeddings.shape[0] == self.num_entities
        )

    def to_dict(self) -> dict:
        d = {
            "apt_id":      self.apt_id,
            "family":      self.family,
            "description": self.description,
            "entity_ids":  self.entity_ids,
            "relations":   self.relations,
            "metadata":    self.metadata,
        }
        if self.embeddings is not None:
            d["embeddings"] = self.embeddings.tolist()
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "APTFingerprint":
        emb = data.pop("embeddings", None)
        fp = cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})
        if emb is not None:
            fp.embeddings = np.array(emb, dtype=np.float32)
        return fp

    def save(self, directory: str | Path) -> Path:
        out = Path(directory) / f"{self.apt_id}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w") as f:
            json.dump(self.to_dict(), f, indent=2)
        return out

    @classmethod
    def load(cls, path: str | Path) -> "APTFingerprint":
        with open(path) as f:
            data = json.load(f)
        return cls.from_dict(data)


# ─────────────────────────────────────────────────────────────────────────────
# Built-in seed fingerprints (structural skeletons without embeddings)
# Embeddings are populated during the extract-and-prune pipeline.
# ─────────────────────────────────────────────────────────────────────────────

SEED_FINGERPRINTS: list[dict] = [
    {
        "apt_id": "stuxnet_s7comm",
        "family": "Stuxnet",
        "description":
            "Stuxnet DLL injection pattern: rogue s7comm packets targeting "
            "specific Siemens PLC models via hardcoded DB password (CVE-2010-2772).",
        "entity_ids": ["dll_inject", "s7comm_send", "plc_coil_write", "hardcoded_key"],
        "relations": [
            [0, 1, "calls"],
            [1, 2, "taints"],
            [3, 1, "reaches"],
        ],
        "metadata": {
            "mitre_techniques": ["T0821", "T0831", "T0836"],
            "cve": ["CVE-2010-2772"],
            "cwe": ["CWE-798", "CWE-284"],
        },
    },
    {
        "apt_id": "triton_safetybypass",
        "family": "TRITON",
        "description":
            "TRITON safety controller bypass: TriStation protocol abuse to disable "
            "Triconex SIS trip function (CVE-2019-6829).",
        "entity_ids": ["tristation_recv", "safety_func_disable", "coil_override"],
        "relations": [
            [0, 1, "taints"],
            [1, 2, "taints"],
        ],
        "metadata": {
            "mitre_techniques": ["T0857", "T0858"],
            "cve": ["CVE-2019-6829"],
            "cwe": ["CWE-345"],
        },
    },
    {
        "apt_id": "havex_opc_scan",
        "family": "HAVEX",
        "description":
            "HAVEX OPC server enumeration: scans for OPC DA servers and exfiltrates "
            "ICS device information.",
        "entity_ids": ["opc_enum", "registry_read", "covert_dns", "exfil_send"],
        "relations": [
            [0, 1, "reads_from"],
            [1, 2, "taints"],
            [2, 3, "taints"],
        ],
        "metadata": {
            "mitre_techniques": ["T0846", "T0882"],
            "cve": [],
            "cwe": ["CWE-200"],
        },
    },
    {
        "apt_id": "blackenergy_modbus",
        "family": "BlackEnergy",
        "description":
            "BlackEnergy Modbus polling loop combined with CIMPLICITY path traversal "
            "(CVE-2014-0751).",
        "entity_ids": ["modbus_poll", "path_traversal", "cfg_overwrite"],
        "relations": [
            [0, 1, "calls"],
            [1, 2, "taints"],
        ],
        "metadata": {
            "mitre_techniques": ["T0861"],
            "cve": ["CVE-2014-0751"],
            "cwe": ["CWE-22"],
        },
    },
]
