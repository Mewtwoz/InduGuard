# VulDetectPro — System Operation Manual

**SCAA: Supply Chain Analysis Agent**  
*Neuro-symbolic ICS Binary Vulnerability Detection*  
Version 1.0.0

---

## Table of Contents

1. [System Overview](#1-system-overview)
2. [Architecture](#2-architecture)
3. [Installation & Quick Start](#3-installation--quick-start)
4. [Front-end Interface Guide](#4-front-end-interface-guide)
   - 4.1 [Dashboard](#41-dashboard)
   - 4.2 [Binary Analysis](#42-binary-analysis)
   - 4.3 [CPG Viewer — Module 1](#43-cpg-viewer--module-1)
   - 4.4 [Semantic Lifting — Module 2](#44-semantic-lifting--module-2)
   - 4.5 [SSCKG Explorer — Module 3](#45-ssckg-explorer--module-3)
   - 4.6 [Risk Analysis — Module 4](#46-risk-analysis--module-4)
   - 4.7 [APT Detection — Module 5](#47-apt-detection--module-5)
   - 4.8 [Test Platform — InduGuard Testbed](#48-test-platform--induguard-testbed)
5. [Backend API Reference](#5-backend-api-reference)
6. [Python CLI Reference](#6-python-cli-reference)
7. [Configuration Reference](#7-configuration-reference)
8. [Troubleshooting](#8-troubleshooting)

---

## 1. System Overview

VulDetectPro is the web front-end for the **Supply Chain Analysis Agent (SCAA)** — a five-module neuro-symbolic pipeline that detects vulnerabilities in stripped ICS firmware binaries without requiring source code. It implements the full methodology described in Chapter 3 of the accompanying paper.

### What the System Does

Given a raw binary (ELF, PE, or firmware image), SCAA:

1. **Extracts** a Code Property Graph (CPG = AST ∪ CFG ∪ PDG) via Joern.
2. **Labels** every basic block with a tier-3 ICS security behavior using a teacher-verifier-student reflexive prompting loop.
3. **Compresses** the CPG into a compact Software Supply Chain Knowledge Graph (SSCKG) using DBSCAN clustering and an 8-type relation ontology.
4. **Scores** every function with a Graphormer-derived composite risk ρ_r using PageRank-style diffusion.
5. **Matches** node embeddings against a library of known APT fingerprints (Stuxnet, TRITON, HAVEX, BlackEnergy) using asymmetric cosine similarity.

### Performance Benchmarks

| Metric | Value | Benchmark |
|---|---|---|
| F1 Score | **89.4%** | InduVul dataset |
| Semantic alignment rate | **94.2%** | 500-function golden set (EVR = 5.8%) |
| False positive rate | **2.1%** | τ_apt = 0.72, Youden J = 0.847 |
| Real-world CVE coverage | **93.3%** | 15-CVE InduGuard testbed (RQ6) |
| Avg analysis latency | **~304 ms** | Per CVE; ~3.4 s per binary |

### Demo Mode

When the Python backend is unreachable, all API calls fall back automatically to built-in mock data (`src/api/mock.ts`). Every page is fully interactive in demo mode — no backend, GPU, or API key is required to explore the interface.

---

## 2. Architecture

### System Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                      Browser  (React 18 + Vite 5)                    │
│                                                                       │
│  ┌─────────┐   ┌──────────────────────────────────────────────────┐  │
│  │ Sidebar │──►│ Dashboard · BinaryAnalysis · CPGViewer            │  │
│  │ (nav)   │   │ SemanticLifting · SSCKGExplorer · RiskAnalysis    │  │
│  └─────────┘   │ APTDetection · TestPlatform                       │  │
│                └─────────────────────┬────────────────────────────┘  │
└──────────────────────────────────────│────────────────────────────────┘
                                       │ fetch /api/*
                           ┌───────────▼──────────────────┐
                           │  Vite dev proxy → :8000       │
                           │  (or mock fallback in demo)   │
                           └───────────┬──────────────────┘
                                       │
┌──────────────────────────────────────▼────────────────────────────────┐
│                   FastAPI  (scaa/server.py, :8000)                      │
│                                                                         │
│  GET  /api/health                  POST /api/pipeline/run               │
│  POST /api/pipeline/upload         GET  /api/cpg/functions              │
│  POST /api/cpg/extract             POST /api/semantic/annotate          │
│  GET  /api/semantic/domain         POST /api/ssckg/build                │
│  POST /api/graphormer/risk         GET  /api/apt/fingerprints           │
│  POST /api/apt/detect              GET  /api/testbed/nodes              │
└──────────────────────────────────────┬────────────────────────────────┘
                                       │ Python imports
┌──────────────────────────────────────▼────────────────────────────────┐
│                    SCAA Python Package  (vuldetectpro/)                 │
│                                                                         │
│  scaa/cpg/          Module 1 — CPGExtractor   (Joern + r2 fallback)    │
│  scaa/semantic/     Module 2 — ReflexivePrompter + QLoRA training       │
│  scaa/ssckg/        Module 3 — SSCKGTransformer  (Φ_E + Φ_R)          │
│  scaa/graphormer/   Module 4 — SSCKGGraphormer + RiskScorer            │
│  scaa/apt/          Module 5 — APTDetector + FingerprintRepository     │
│  scaa/pipeline.py   End-to-end orchestrator (SCAAPipeline)             │
│  scaa/utils/        Shared utilities (graph, embedding)                │
└────────────────────────────────────────────────────────────────────────┘
```

### Technology Stack

| Layer | Technology | Version |
|---|---|---|
| UI framework | React + TypeScript | 18 / 5.x |
| Build tool | Vite | 5.x |
| Styling | Tailwind CSS | 3.x |
| Charts | Recharts | 2.x |
| Icons | Lucide React | latest |
| Graph visualization | Custom SVG | — |
| Routing | React Router | 6.x |
| API client | Fetch with mock fallback | — |
| Backend | FastAPI + Uvicorn | ≥0.111 / ≥0.29 |
| Core ML | PyTorch + Transformers | ≥2.2 / ≥4.41 |
| Graph ML | PyTorch Geometric | ≥2.5 |
| Clustering | scikit-learn (DBSCAN) | ≥1.4 |
| Binary analysis | Joern CPG server + radare2 | — |

---

## 3. Installation & Quick Start

### Prerequisites

- Node.js ≥ 20, npm ≥ 10
- Python ≥ 3.11 (for live backend)
- Joern CPG server (optional; radare2 used as fallback)

### Front-end Only (Demo Mode)

```bash
cd vuldetect_Front-end/

# Install dependencies
npm install

# Start development server
npm run dev
# → http://localhost:5173

# Production build
npm run build
# Output written to dist/
```

The UI loads immediately with mock data. No backend or API keys are needed.

### Full Stack (Live Analysis)

```bash
# Terminal 1 — Python backend
cd vuldetectpro/
pip install -e .
uvicorn scaa.server:app --reload --port 8000

# Terminal 2 — front-end (proxies /api/* → :8000 automatically)
cd vuldetect_Front-end/
npm run dev
```

### Environment Variables (backend)

| Variable | Required | Description |
|---|---|---|
| `DEEPSEEK_API_KEY` | Yes (Module 2) | API key for DeepSeek-v3 teacher model |
| `SCAA_CONFIG` | No | Path to config YAML (default: `config/default.yaml`) |

### First-time Model Setup

The large model files (≥3 GB) are represented by empty placeholder folders. Populate them before running live analysis:

```bash
# 1. Download Qwen3-7B base weights into the placeholder folder
huggingface-cli download Qwen/Qwen3-7B --local-dir models/qwen3_7b/

# 2. Fine-tune with QLoRA on the annotated corpus
python -m scaa.semantic.train_qlora --config config/default.yaml

# 3. Train the Graphormer on labeled SSCKGs
python scripts/train_graphormer.py \
    --train data/train_ssckgs.jsonl \
    --val   data/val_ssckgs.jsonl \
    --config config/default.yaml

# 4. Generate APT fingerprint embeddings
python -c "
from scaa.apt.repository import FingerprintRepository
from scaa.graphormer.model import SSCKGGraphormer
repo = FingerprintRepository('data/apt_fingerprints/')
repo.load_all()
# repo.populate_embeddings(graphormer_fn)  # pass loaded graphormer
"
```

---

## 4. Front-end Interface Guide

All pages share a fixed left sidebar (56px wide) for navigation and a sticky top header showing system status. Two status indicators in the header reflect live connectivity:

- **Joern CPG Server** — green when the Joern REST API is reachable on port 8080
- **Qwen3 Agent** — green when the SCAA FastAPI server is reachable on port 8000

When either is offline, the corresponding module falls back to mock data silently.

---

### 4.1 Dashboard

**Route:** `/`

The central overview page. All data refreshes when the page is visited.

#### Layout

```
┌──────────────────────────────────────────────────────────────┐
│  Stat card   Stat card   Stat card   Stat card               │
│  (vuln fns)  (APT alerts)(avg latency)(F1 score)             │
├───────────────────────────┬──────────────────────────────────┤
│  Detection Trend (7 days) │  CWE Distribution (top 6)        │
│  Area chart               │  Horizontal bar chart            │
├───────────────────────────┴──────────────────────────────────┤
│  Recent APT Alerts                                            │
│  (family · severity · similarity bar · binary path)          │
├──────────────────────────────────────────────────────────────┤
│  Module Performance   M1   M2   M3   M4   M5                 │
│  (F1 / score per module with sub-label)                      │
└──────────────────────────────────────────────────────────────┘
```

#### Stat Cards

| Card | Metric | Source |
|---|---|---|
| Vulnerable Functions | Functions with risk score ≥ 0.65 | Today's pipeline runs |
| APT Alerts | Alerts with severity ≥ medium | Module 5 output |
| Avg Latency | Mean ms per binary | Pipeline timing logs |
| F1 Score | Model F1 on InduVul | Offline benchmark |

#### Usage

- Hover any chart data point for exact values.
- Click **View all →** in the APT alerts panel to jump to `/apt`.
- The module performance row at the bottom gives a quick sanity check after system startup — all five should show green scores.

---

### 4.2 Binary Analysis

**Route:** `/analyse`

The primary analysis interface. Upload a binary and monitor the full five-stage pipeline in real time.

#### Layout

```
┌──────────────────────────────────────────────────────────────┐
│  Upload zone  (drag & drop, or type a path)                  │
│  ┌──────────────────────────────────────────────────────┐   │
│  │   Drop .elf / .bin / .exe / .dll / .so here           │   │
│  │   or  [Browse file]  /  [Enter path]                  │   │
│  └──────────────────────────────────────────────────────┘   │
├──────────────────────────────────────────────────────────────┤
│  Pipeline tracker                                             │
│  ① CPG Extraction  ② Semantic Lifting  ③ SSCKG               │
│  ④ Risk Reasoning  ⑤ APT Fingerprinting                      │
├──────────────────────────────────────────────────────────────┤
│  Analysis log  (timestamped, colour-coded)                    │
├──────────────────────────────────────────────────────────────┤
│  Result summary card  (appears on completion)                 │
└──────────────────────────────────────────────────────────────┘
```

#### Pipeline Stage Tracker

Each stage badge transitions through three states:

| State | Indicator | CSS class |
|---|---|---|
| Pending | Grey dot | `text-slate-500` |
| Running | Animated spinner + ring pulse | `animate-spin`, `pulse-ring` |
| Done | Green check ✓ + elapsed ms | `text-green-400` |

| Stage | Module | Duration (typical) |
|---|---|---|
| ① CPG Extraction | `scaa/cpg/extractor.py` | 400–800 ms |
| ② Semantic Lifting | `scaa/semantic/reflexive.py` | 800–1200 ms |
| ③ SSCKG Construction | `scaa/ssckg/transformer.py` | 200–400 ms |
| ④ Risk Reasoning | `scaa/graphormer/model.py` | 150–300 ms |
| ⑤ APT Fingerprinting | `scaa/apt/detector.py` | 50–150 ms |

#### Analysis Log

Green lines signal completed steps; indigo lines indicate the active step. The log is scrollable and clears on each new run.

#### Result Summary Card

Appears after all stages complete. Shows:

- **Vulnerable functions** count and percentage
- **Max risk score** with color-coded badge (Critical / High / Medium / Low)
- **APT alerts** count
- **Total latency** in ms

---

### 4.3 CPG Viewer — Module 1

**Route:** `/cpg`

Visualises the Code Property Graph produced by `scaa/cpg/extractor.py`.

#### Layout

```
┌────────────────┬───────────────────────────────────────────────┐
│  Controls      │  SVG graph canvas                              │
│                │                                                │
│  Function:     │  Nodes (rectangles, color by node type)        │
│  [selector ▼]  │  Edges (lines, color by edge kind)            │
│                │  Arrow markers on each edge                    │
│  Edge types:   │                                                │
│  ☑ AST         │  Click any node → detail panel (right)        │
│  ☑ CFG         │                                                │
│  ☑ PDG         ├───────────────────────────────────────────────┤
│  ☑ CDG         │  Node detail panel                             │
│  ☑ CALL        │  id · type · line number · abstract_label     │
│                │  code fragment (first 120 chars)               │
│  [+] [−] zoom  │                                                │
│                │                                                │
│  Graph stats   │                                                │
│  nodes / edges │                                                │
└────────────────┴───────────────────────────────────────────────┘
```

#### Node Color Coding

| Color | Node Type | Example |
|---|---|---|
| Indigo | METHOD | function entry point |
| Teal | CALL | `recv(...)`, `memcpy(...)` |
| Amber | IDENTIFIER | variable references |
| Purple | LITERAL | constants, string literals |
| Green | RETURN | return statements |
| Slate | other | block/control nodes |

#### Edge Color Coding

| Color | Edge Kind | Semantic meaning |
|---|---|---|
| Indigo | AST | Syntactic parent–child |
| Green | CFG | Control flow successor |
| Orange | PDG | Data dependency (def → use) |
| Amber | CDG | Control dependence |
| Cyan | CALL | Inter-function call |

#### Interaction

- **Select function** from the dropdown to switch the graph.
- **Toggle edge types** to focus on a specific layer (e.g., PDG-only to trace data flow).
- **Zoom in/out** with the +/− buttons or mouse scroll.
- **Click a node** to open the detail panel. The selected node is highlighted with a bright border.

---

### 4.4 Semantic Lifting — Module 2

**Route:** `/semantic`

Shows the output of the reflexive prompting pipeline (§3.2), which assigns a 3-tier ICS security label to each basic block via the Teacher→Verifier→Student loop.

#### Tabs

##### Block Annotations

The main view. Two sections:

**Verified blocks** (green header) — annotations accepted by the Joern structural verifier as sound:

| Column | Description |
|---|---|
| Block ID | Basic block index within the function |
| Tier badge | Tier 1 (broad category) / Tier 2 (sub-category) / Tier 3 (precise label) |
| Label | The assigned abstract domain label, e.g. `Overflow_Buffer_Copy` |
| Confidence | Model confidence score 0–100%, shown as a bar |
| Verdict | `SAT` (data-flow path confirmed) / `SKIP` (no relevant path to check) |

**Rejected blocks** (amber header) — annotations the verifier flagged as `UNSAT` (hallucinated data-flow claims). These are excluded from the training corpus:

Same columns as above, with verdict shown as `UNSAT` and the row dimmed. The rejection rate is shown in the section header.

> **Paper context:** The 15.8% rejection rate observed during training means roughly 1 in 6 teacher annotations was hallucinated. The verifier's structural check (Joern CPG traversal) catches these before they propagate to the student model.

##### Domain Lattice

A hierarchical column view of the full 3-tier ICS abstract domain A. The five Tier-1 macro-categories are shown as column headers, with their Tier-2 and Tier-3 children listed below.

```
Network          Memory          Hardware_PLC     FileSystem       Cryptography
─────────────    ─────────────   ──────────────   ────────────     ────────────
Socket_Init      Buffer_Safety   Coil_Write        File_Safety     Crypto_Use
  Unauth…          Overflow…       Unauthenticated…   Unsafe…        Weak_Key…
  Cleartext…       Unbounded…      Direct_Register…   …              Cleartext…
Protocol_Parse   Integer_Ops     PLC_Safety        …                …
  …               …                …
```

Click any node to see its CWE mappings in a tooltip.

##### EVR Meter

Empirical Violation Rate metrics computed on the 500-function golden set:

- **Alignment rate (94.2%)** — proportion of predictions that are sound
- **EVR (5.8%)** — proportion that are under-approximate (unsound)
- **Violation breakdown** — bar chart by failure category (wrong tier, label mismatch, fabricated path)

The EVR budget is configured at `semantic.evr_threshold: 0.10` in `default.yaml`. An EVR above this threshold should trigger retraining.

---

### 4.5 SSCKG Explorer — Module 3

**Route:** `/ssckg`

Explores the Software Supply Chain Knowledge Graph produced by `scaa/ssckg/transformer.py` after the Φ transformation (Φ_E entity elevation + Φ_R relation extraction).

#### Layout

```
┌──────────────────┬────────────────────────────────────────────┐
│  Controls        │  SVG graph canvas (3/4 width)               │
│                  │                                              │
│  Relation types  │  Entities = circles                         │
│  ☑ taints        │    size ∝ composite risk                    │
│  ☑ reaches       │    color = risk level (red/orange/amber/    │
│  ☑ vulnerable_to │              green)                         │
│  ☑ calls         │    inner arc = composite risk %             │
│  ☑ depends_on    │    outer halo = risk intensity              │
│  ☑ imports       │  Relations = quadratic bezier curves        │
│  ☑ reads_from    │    color = relation type                    │
│  ☑ writes_to     │    arrow markers on destination             │
│                  │    taint/reaches = thicker stroke            │
│  [Taint only]    │                                              │
│                  │  Click entity → detail panel (left)         │
│  Graph stats     │                                              │
│  Entities / Rels │                                              │
│  Taint paths     │                                              │
│                  │                                              │
│  Entity detail   │                                              │
│  (on click)      │                                              │
└──────────────────┴────────────────────────────────────────────┘
│  Entity Risk Summary table (full width, sorted by composite risk) │
└──────────────────────────────────────────────────────────────────┘
```

#### Understanding the Graph

The SSCKG is a compressed view of the CPG. A correct Φ transformation always produces **fewer entities than the CPG had nodes**, because:
- **Φ_E (structural collapse):** groups instruction-level nodes by basic block.
- **Φ_E (semantic clustering):** merges blocks with cosine similarity ≥ (1 − ε) in SBERT embedding space (ε = 0.30).

The `taints` and `reaches` edges form the taint propagation chain — the path from an attacker-controlled input to a dangerous sink. Use **"Taint paths only"** to isolate these.

#### Relation Ontology (Σ_R)

| Relation | Color | Weight | Meaning |
|---|---|---|---|
| `taints` | Red | 1.0 | Direct taint flow from input to sink |
| `reaches` | Orange | 0.9 | Indirect taint (multi-hop propagation) |
| `vulnerable_to` | Dark red | 1.0 | Entity matched to a CVE description |
| `writes_to` | Amber | 0.6 | Memory write operation |
| `reads_from` | Green | 0.5 | Memory read operation |
| `calls` | Indigo | 0.3 | Function call edge |
| `depends_on` | Purple | 0.3 | Data dependency |
| `imports` | Violet | 0.2 | Library import edge |

#### Entity Table

Sortable by any column. CVE matches are shown as red monospace tags. Click any row to highlight the corresponding node in the graph above.

---

### 4.6 Risk Analysis — Module 4

**Route:** `/risk`

Shows Graphormer inference results and the composite risk scores ρ_r computed via PageRank diffusion (Eq. 7).

#### Layout

```
┌────────────┬────────────┬────────────┬────────────┐
│ Graph Risk │ Verdict    │ Embed Dim  │ Latency    │  ← Summary cards
│ 91.2%      │ VULNERABLE │ 256        │ 47 ms      │
└────────────┴────────────┴────────────┴────────────┘
┌──────────────────────────────┬─────────────────────┐
│  Per-function risk ρ_r        │  Risk domain radar   │
│  Horizontal bar chart         │  (6 security domains)│
│  color-coded by risk tier     │                      │
└──────────────────────────────┴─────────────────────┘
┌──────────────────────────────────────────────────────┐
│  Risk heatmap — Entity × Function                    │
│  rows: entity types   cols: function names           │
│  cell color: composite ρ_r value                     │
└──────────────────────────────────────────────────────┘
┌──────────────────────────────────────────────────────┐
│  Top-5 risky entities                                 │
│  #1 · name · label · inherent risk · composite risk   │
│  CVE match tags                                       │
└──────────────────────────────────────────────────────┘
```

#### Key Equations Visualised

**Composite risk (Eq. 7):**  
`ρ_r(v) = β · ρ_inherent(v) + (1−β) · (1/|N(v)|) Σ_{u∈N(v)} w_vu · ρ_r(u)`  
where β = 0.15 (PageRank damping), w_vu from Σ_R relation weights.

**Inherent risk (Eq. 8):**  
`ρ_inherent(v) = cos(SBERT(description(v)), SBERT(ICS-CVE-corpus))`

**Graph attention bias (Eq. 6):**  
`A_ij = (z_i W_Q)(z_j W_K)ᵀ/√d + b_φ(v_i,v_j) + b_φ(e_ij) · w_vu`

#### Heatmap Color Scale

| Color | Range | Risk level |
|---|---|---|
| Dark red | ≥ 85% | Critical |
| Dark orange | 65–84% | High |
| Dark amber | 40–64% | Medium |
| Dark green | < 40% | Low |

The β slider (shown in the heatmap header) lets you adjust the damping factor and observe how risk diffuses across the SSCKG.

---

### 4.7 APT Detection — Module 5

**Route:** `/apt`

APT fingerprint library management, similarity matching, and active alert review.

#### Layout

```
┌──────────────────────┬─────────────────────────────────────────┐
│  Fingerprint Library  │  Similarity Scores — target binary      │
│  (1/3 width)          │                                         │
│  ┌─────────────────┐  │  Stuxnet  ████████████████░░░░  88.7%  ALERT
│  │ Stuxnet         │  │  HAVEX    ████████████░░░░░░░░  74.3%  ALERT
│  │ APT-ICS-001     │  │  TRITON   █████████░░░░░░░░░░░  60.8%  below τ
│  │ ✓  42 entities  │  │  BlackEnergy ██████░░░░░░░░░░░  43.1%  below τ
│  │ T0800 · T0810   │  │                                         │
│  │ CVE-2010-2772   │  │  │ τ = 0.72 threshold line              │
│  └─────────────────┘  │                                         │
│  (4 fingerprints)     ├─────────────────────────────────────────┤
│                       │  Behavioural match radar                 │
│  Threshold τ_apt card │  Selected fingerprint vs. target binary  │
│  τ = 0.72             │  (6 domains: Coil Write, S7 Protocol,   │
│  J = 0.847            │   DLL Inject, Auth Bypass, Net Exfil,   │
│  FPR = 2.1%           │   Crypto)                               │
│                       ├─────────────────────────────────────────┤
│                       │  Active Alerts                           │
│                       │  (family · severity · similarity · path) │
└──────────────────────┴─────────────────────────────────────────┘
```

#### Fingerprint Library Panel

Each card shows:

| Field | Description |
|---|---|
| Family name | Human-readable malware family |
| apt_id | Unique identifier used in API calls |
| ✓ / ✗ | Whether Graphormer embeddings are populated |
| Entity count | Number of behavioral entities in the fingerprint subgraph |
| MITRE tags | ATT&CK for ICS technique IDs (blue) |
| CVE tags | Associated CVEs (red) |

Click a card to update the behavioral match radar with that fingerprint's profile.

#### Similarity Score Bars

Each bar shows the Eq. 9 similarity score:  
`Sim(G_apt, G_target) = (1/|V_apt|) Σ_{v∈V_apt} max_{u∈V_target} cos(z_u, z_v)`

The yellow vertical line marks the current τ_apt threshold. Bars crossing the threshold show an **ALERT** badge; bars below show **below τ**.

#### Threshold Calibration (τ_apt card)

τ_apt is calibrated via Youden's J statistic on a held-out validation set:  
`J = TPR − FPR`, maximised subject to FPR ≤ 5%.

The card shows the resulting τ, J, and actual FPR. Re-calibrate via:

```python
from scaa.apt.detector import APTDetector
detector = APTDetector.from_config("config/default.yaml")
new_tau = detector.calibrate_threshold(y_true, similarity_scores)
```

#### Alert Severity Classification

| Severity | Similarity threshold | Action |
|---|---|---|
| High | ≥ 0.85 | Immediate incident response |
| Medium | 0.72–0.84 | Investigation required |
| Low | 0.60–0.71 | Monitor and log |

---

### 4.8 Test Platform — InduGuard Testbed

**Route:** `/testbed`

Hybrid virtual-physical ICS evaluation environment for RQ6 validation. Tests the system against 15 real-world ICS CVEs across 8 testbed nodes.

#### Tabs

##### Testbed (Topology View)

SVG diagram of the InduGuard hybrid testbed topology:

```
                        ┌──────────────┐
              ┌────────►│ Siemens WinCC├──────►S7-1200 PLC
              │         │ (HMI) :10    │       :10.0.2.1
              │         └──────────────┘
  Attacker VM─►ICS GW
  :10.0.0.99   :10.0.1.1│ ┌────────────┐       ┌──────────────────┐
              │         └►│AVEVA InTouch├──────►│Rockwell ControlLogix│
              │           │ (HMI) :11  │   └──►│Schneider M340    │
              │           └────────────┘       └──────────────────┘
              │
              └────────►OSIsoft PI Historian
                         :10.0.1.20
```

During test execution:
- The **node under active test** turns amber with a pulsing border.
- **Network links** to/from the active node become yellow dashed lines.
- The sidebar status dot shows which node is currently being tested.

##### Results (CVE Table)

Live table that populates row by row as each test runs.

| Column | Description |
|---|---|
| CVE ID | CVE identifier |
| Family | Malware/vulnerability family name |
| Category | `Protocol Fuzzing` · `Auth & Crypto` · `SCADA/HMI` · `APT` |
| Vendor | Target PLC/HMI manufacturer |
| CWE | Root-cause weakness ID |
| Severity | `Critical` / `High` / `Medium` |
| Result | `Detected ✓` / `Partial ⚠` / `Missed ✗` |
| Score | Detection confidence (progress bar + %) |
| Latency | Per-CVE analysis time (ms) |

Row status transitions: `—` (pending) → spinner (running) → colored result badge.

##### Summary

Aggregated statistics after the full suite runs:

- **Detection by category** — grouped bar chart (detected vs. total per category)
- **Overall Results** — three stat boxes: Detected, Partial, Coverage %
- **Key metrics** — avg detection score (0.864), avg latency (304 ms), FPR (2.1%), only miss (CVE-2019-6829 TRITON, partial detection)

> **TRITON note:** The partial detection of CVE-2019-6829 is attributable to heavy obfuscation of the TriStation protocol handler. The system detects the surrounding unsafe memory operations but cannot confirm the specific safety-system bypass path. See paper §5.6 for analysis.

#### Running the CVE Suite

1. Navigate to the **Testbed** tab to verify all 8 nodes are online.
2. Click **Run CVE Suite** (top-right toolbar).
3. The page automatically switches to the **Results** tab.
4. Each of the 15 CVEs is tested sequentially (~280–480 ms each).
5. Corresponding testbed nodes animate during their test.
6. When the suite completes, switch to **Summary** for aggregated results.

Total suite duration: approximately 6–8 seconds in demo mode.

---

## 5. Backend API Reference

All endpoints accept and return `application/json` unless noted. The Vite dev server proxies `/api/*` → `localhost:8000`. TypeScript types for all request/response shapes are in `src/types/index.ts`.

### Health

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Service status and per-module availability flags |

**Response:**
```json
{
  "status": "ok",
  "version": "1.0.0",
  "modules": {
    "cpg_extractor": true,
    "semantic_lifter": true,
    "ssckg_builder": true,
    "graphormer": false,
    "apt_detector": true
  }
}
```

### Pipeline

| Method | Endpoint | Body | Description |
|---|---|---|---|
| `POST` | `/api/pipeline/run` | `{ binary_path, max_functions? }` | Run all 5 modules on a server-side file path |
| `POST` | `/api/pipeline/upload` | `multipart/form-data` file field | Upload binary, analyze, return summary |

### Module 1 — CPG

| Method | Endpoint | Params | Description |
|---|---|---|---|
| `POST` | `/api/cpg/extract` | `{ binary_path, function_name? }` | Extract CPG nodes and edges |
| `GET` | `/api/cpg/functions` | `?binary_path=…` | List extractable function names |

### Module 2 — Semantic Lifting

| Method | Endpoint | Body | Description |
|---|---|---|---|
| `POST` | `/api/semantic/annotate` | `{ binary_path, function_name }` | Annotate one function via reflexive prompting |
| `GET` | `/api/semantic/domain` | — | Return the full abstract domain lattice |

### Module 3 — SSCKG

| Method | Endpoint | Body | Description |
|---|---|---|---|
| `POST` | `/api/ssckg/build` | `{ binary_path, function_name }` | Build SSCKG and return entities + relations |

### Module 4 — Graphormer / Risk

| Method | Endpoint | Body | Description |
|---|---|---|---|
| `POST` | `/api/graphormer/risk` | `{ binary_path, function_name }` | Compute composite risk scores |

### Module 5 — APT Detection

| Method | Endpoint | Body | Description |
|---|---|---|---|
| `POST` | `/api/apt/detect` | `{ binary_path, function_name }` | Run fingerprint matching, return alerts |
| `GET` | `/api/apt/fingerprints` | — | List all loaded APT fingerprints |

### Testbed

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/testbed/nodes` | Return static topology (nodes + links) |

---

## 6. Python CLI Reference

After installing with `pip install -e .`, the following commands are available:

### `scaa-run` — Full Pipeline

```bash
scaa-run firmware.elf \
    [--config config/default.yaml] \
    [--out results.json] \
    [--functions s7comm_recv modbus_handler]
```

Runs all five modules and prints a summary table. Use `--functions` to limit analysis to specific functions.

### `scaa-build-ssckg` — Build SSCKG Only

```bash
scaa-build-ssckg firmware.elf \
    [--config config/default.yaml] \
    [--out firmware.ssckg.json] \
    [--function s7comm_recv]
```

Outputs a JSON file with all SSCKG entities and relations for each analyzed function.

### `scaa-eval` — Evaluation Suite

```bash
scaa-eval \
    --dataset data/induVul_test.jsonl \
    --config  config/default.yaml \
    --out     eval_results.json
```

Runs RQ1–RQ6 evaluation and prints sklearn classification metrics.

### Training Scripts

```bash
# Fine-tune the student model (Module 2)
python -m scaa.semantic.train_qlora --config config/default.yaml

# Train the Graphormer (Module 4)
python scripts/train_graphormer.py \
    --train data/train_ssckgs.jsonl \
    --val   data/val_ssckgs.jsonl

# Extract CPGs to JSON files (offline preprocessing)
python scripts/extract_cpg.py \
    --binary firmware.elf \
    --out    data/cpgs/
```

---

## 7. Configuration Reference

All runtime parameters live in `vuldetectpro/config/default.yaml`.

### `pipeline` section

| Key | Default | Description |
|---|---|---|
| `device` | `"cuda"` | PyTorch device (`"cuda"` or `"cpu"`) |
| `batch_size` | `32` | Batch size for Graphormer training |
| `output_dir` | `"outputs/"` | Default output directory |

### `cpg` section (Module 1)

| Key | Default | Description |
|---|---|---|
| `joern_host` | `"localhost"` | Joern CPG server hostname |
| `joern_port` | `8080` | Joern CPG server port |
| `joern_timeout` | `120` | Per-binary timeout (seconds) |
| `max_nodes` | `200000` | Skip binaries exceeding this node count |

### `semantic` section (Module 2)

| Key | Default | Description |
|---|---|---|
| `teacher_model` | `"deepseek-chat"` | Teacher model ID for DeepSeek API |
| `teacher_api_base` | DeepSeek v1 URL | OpenAI-compatible API base |
| `teacher_api_key_env` | `"DEEPSEEK_API_KEY"` | Environment variable holding the API key |
| `student_model_path` | `"models/qwen3_7b/"` | Path to fine-tuned student model weights |
| `student_load_in_4bit` | `true` | Enable bitsandbytes 4-bit quantization |
| `qlora_rank` | `16` | QLoRA rank r |
| `qlora_alpha` | `32` | QLoRA scaling α |
| `learning_rate` | `2e-4` | Fine-tuning learning rate |
| `train_epochs` | `5` | Number of training epochs |
| `evr_threshold` | `0.10` | Maximum acceptable EVR (10%) |

### `ssckg` section (Module 3)

| Key | Default | Description |
|---|---|---|
| `dbscan_eps` | `0.30` | DBSCAN ε for semantic clustering |
| `dbscan_min_samples` | `2` | DBSCAN minimum cluster size |
| `sbert_model` | `"all-MiniLM-L6-v2"` | Sentence-BERT model for entity embeddings |
| `relation_weights.taints` | `1.0` | Edge weight w_vu for taint relations |
| `relation_weights.reaches` | `0.9` | Edge weight for reaches |
| `relation_weights.vulnerable_to` | `1.0` | Edge weight for vulnerable_to |

### `graphormer` section (Module 4)

| Key | Default | Description |
|---|---|---|
| `hidden_dim` | `256` | d_model (embedding dimension) |
| `num_layers` | `6` | Number of transformer layers |
| `num_heads` | `8` | Number of attention heads |
| `dropout` | `0.1` | Dropout probability |
| `max_path_distance` | `20` | Spatial bias clamp distance |
| `beta` | `0.15` | PageRank damping factor (Eq. 7) |
| `checkpoint_dir` | `"models/graphormer/"` | Checkpoint save/load directory |

### `apt` section (Module 5)

| Key | Default | Description |
|---|---|---|
| `fingerprint_dir` | `"data/apt_fingerprints/"` | APT fingerprint storage directory |
| `tau_apt` | `0.72` | Default detection threshold (overridden by Youden-J calibration) |
| `fpr_budget` | `0.05` | Maximum acceptable false positive rate (5%) |
| `alert_severity_map.high` | `0.85` | Similarity score for High severity |
| `alert_severity_map.medium` | `0.72` | Similarity score for Medium severity |
| `alert_severity_map.low` | `0.60` | Similarity score for Low severity |

---

## 8. Troubleshooting

### Sidebar shows "Backend: ● offline"

The SCAA FastAPI server is not running or not reachable on port 8000. The UI continues to work in demo mode with mock data.

```bash
cd vuldetectpro/
uvicorn scaa.server:app --reload --port 8000
```

If the port is in use: `uvicorn scaa.server:app --port 8001` and update `vite.config.ts` to proxy to `:8001`.

### Header shows "Joern CPG Server ● offline"

Joern is not running on port 8080. `CPGExtractor` will fall back to radare2 for disassembly. This produces simpler CPGs (no inter-function call edges) but the pipeline continues.

Start Joern: `joern --server --server-host localhost --server-port 8080`

### Graphormer shows 0% risk / random scores

No trained checkpoint exists at `models/graphormer/best.pt`. The model is initialised with random weights.

```bash
python scripts/train_graphormer.py \
    --train data/train_ssckgs.jsonl \
    --val   data/val_ssckgs.jsonl \
    --config config/default.yaml
```

### Student model using heuristic fallback

`models/qwen3_7b/` is empty (large-file placeholder). The `StudentModel` detects this and uses a 22-rule keyword heuristic instead, which achieves lower precision but allows the full pipeline to run.

To use the real model:

```bash
huggingface-cli download Qwen/Qwen3-7B --local-dir models/qwen3_7b/
python -m scaa.semantic.train_qlora --config config/default.yaml
```

### APT fingerprints show ✗ (no embeddings)

Fingerprints are loaded but their Graphormer subgraph embeddings have not been computed. This requires a trained Graphormer checkpoint.

```python
from scaa.apt.repository import FingerprintRepository
repo = FingerprintRepository("data/apt_fingerprints/")
repo.load_all()
# Pass a callable that maps SSCKGraph → np.ndarray of shape [n_entities, 256]
repo.populate_embeddings(graphormer_forward_fn)
repo.save()
```

### SSCKG has more entities than expected

Check whether the DBSCAN ε parameter is too large (merging too aggressively) or too small (no merging at all). Default ε = 0.30 corresponds to a cosine similarity threshold of 0.70.

Inspect clustering behavior:

```python
from scaa.ssckg.entity_elevation import semantic_cluster
# Pass a list of (entity, embedding) tuples and inspect cluster assignments
```

### EVR exceeds the 10% budget

More than 10% of annotations on the golden set are unsound. This usually means the teacher model is hallucinating at a higher rate. Options:

1. Increase the verifier strictness in `scaa/semantic/verifier.py`.
2. Add more examples to the golden set (`data/golden_set.jsonl`).
3. Use a stronger teacher model (e.g., update `teacher_model` to `deepseek-reasoner`).

### Front-end dev server port conflict

```bash
npm run dev -- --port 5174
```

### TypeScript compilation errors

```bash
cd vuldetect_Front-end/
npx tsc --noEmit    # type-check without building
npm run build       # full build with error output
```

---

*VulDetectPro SCAA v1.0.0 — Front-end and operation manual for the neuro-symbolic ICS vulnerability detection pipeline described in Chapter 3.*
