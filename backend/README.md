# VulDetectPro — SCAA Codebase

**Supply Chain Analysis Agent (SCAA)**: a neuro-symbolic framework for
vulnerability detection in stripped industrial control system (ICS) binaries.

Implements the full methodology from *Chapter 3* of the accompanying paper.

---

## Architecture

```
binary (PE / ELF / firmware)
    │
    │  Module 1 — CPG Extraction          scaa/cpg/
    ▼
G_cpg  (AST + CFG + PDG unified graph)
    │
    │  Module 2 — Semantic Lifting        scaa/semantic/
    │    Teacher (DeepSeek-v3)  →  Joern Verifier  →  Student (Qwen3-7B QLoRA)
    ▼
AnnotatedFunction  (each block labelled with a 3-tier ICS domain label)
    │
    │  Module 3 — SSCKG Construction      scaa/ssckg/
    │    Φ_E: structural collapse + DBSCAN clustering
    │    Φ_R: 8-type relation ontology Σ_R
    ▼
G_ssckg  (compact knowledge graph with typed vulnerability relations)
    │
    │  Module 4 — Graphormer              scaa/graphormer/
    │    Domain-specific edge encoding (Eq. 6)
    │    Composite risk score ρ_r (Eq. 7-8)
    ▼
Node embeddings  +  risk scores
    │
    │  Module 5 — APT Fingerprinting      scaa/apt/
    │    Asymmetric cosine similarity (Eq. 9)
    │    Youden-J threshold calibration
    ▼
PipelineResult  (alerts + ranked risk report)
```

---

## Repository Layout

```
vuldetectpro/
├── config/
│   ├── default.yaml            Main pipeline configuration
│   └── abstract_domain.yaml    ICS 3-tier lattice (human-readable)
├── data/
│   ├── domain/ics_lattice.json Full lattice with CWE mappings
│   └── apt_fingerprints/       APT subgraph fingerprint store (JSON)
├── models/
│   ├── qwen3_7b/               [LARGE — placeholder] Qwen3-7B base weights
│   └── graphormer/             Trained Graphormer checkpoint (best.pt)
├── scaa/
│   ├── pipeline.py             End-to-end orchestrator
│   ├── cpg/                    Module 1: CPG extraction
│   ├── semantic/               Module 2: Semantic lifting + QLoRA training
│   ├── ssckg/                  Module 3: SSCKG construction
│   ├── graphormer/             Module 4: Graphormer model + training
│   ├── apt/                    Module 5: APT fingerprinting
│   └── utils/                  Shared graph and embedding utilities
├── scripts/
│   ├── run_pipeline.py         End-to-end CLI
│   ├── extract_cpg.py          Binary → CPG JSON
│   ├── train_graphormer.py     Train the risk model
│   └── evaluate.py             RQ1–RQ6 evaluation
└── tests/                      pytest suite (no GPU / API key required)
```

---

## Quick Start

```bash
# 1. Install dependencies
pip install -e .

# 2. Run tests (synthetic data, no external services needed)
pytest tests/ -v

# 3. Analyse a binary (requires Joern server or radare2)
python scripts/run_pipeline.py firmware.elf --config config/default.yaml

# 4. Train the Graphormer on labelled SSCKG samples
python scripts/train_graphormer.py \
    --train data/train_ssckgs.jsonl \
    --val   data/val_ssckgs.jsonl

# 5. Fine-tune the student model (QLoRA — requires Qwen3-7B weights)
python -m scaa.semantic.train_qlora --config config/default.yaml

# 6. Evaluate (RQ1–RQ6)
python scripts/evaluate.py --test data/test_ssckgs.jsonl --rq all
```

---

## Key Design Decisions

| Choice | Rationale |
|--------|-----------|
| Joern CPG server | Unified AST+CFG+PDG extraction with Scala traversal API |
| Qwen3-7B student | Deployable on 24 GB VRAM offline; strong code benchmarks |
| DeepSeek-v3 teacher | Broad semantic reasoning; supplies verified training signal |
| DBSCAN clustering | No prior knowledge of cluster count; handles noise functions |
| Graphormer | Global attention avoids GNN over-smoothing on long dependency chains |
| PageRank-style risk diffusion | Principled propagation through upstream dependency chains |
| Asymmetric APT similarity | Fingerprint coverage is necessary; extra benign code is allowed |
| Youden's J threshold | Maximises TPR while constraining FPR ≤ 5% (alert fatigue) |

---

## Large Files (Placeholders)

The following directories contain only `.gitkeep` stubs because the actual
files exceed 3 GB:

- `models/qwen3_7b/` — Qwen3-7B base model (download from HuggingFace)
- `models/graphormer/` — trained checkpoint (populated by `train_graphormer.py`)
- `data/apt_fingerprints/` — populated by running the APT extraction pipeline
