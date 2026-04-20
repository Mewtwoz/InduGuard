# InduGuard

**A neuro-symbolic vulnerability detection framework for Industrial Control System (ICS) binaries.**

InduGuard combines code-property-graph extraction, LLM-driven semantic lifting,
a domain-adapted Graphormer, and APT fingerprint matching into a single
end-to-end pipeline — reachable from a CLI, a REST API, or a browser UI.

---

## Structure

```
InduGuard/
├── backend/    Core detection engine (Python) — SCAA pipeline
│   ├── scaa/           5-module pipeline (CPG → Semantic → SSCKG → Graphormer → APT)
│   ├── config/         YAML configs (pipeline, LLM, abstract-domain lattice)
│   ├── scripts/        CLI entry points (run_pipeline, build_ssckg, evaluate)
│   ├── data/           ICS lattice, APT fingerprints, training corpora
│   ├── models/         Qwen3-7B + Graphormer checkpoints (placeholders)
│   └── tests/          pytest suite (no GPU / API key required)
│
├── frontend/   Web UI (React + Vite + Tailwind + Recharts)
│   └── src/
│       ├── api/        Typed REST client (auto-falls-back to mocks offline)
│       ├── pages/      Dashboard, BinaryAnalysis, CPGViewer, SemanticLifting,
│       │               SSCKGExplorer, RiskAnalysis, APTDetection, TestPlatform
│       ├── components/ Shared layout + badges
│       └── types/      TS mirrors of the backend pydantic models
│
└── README.md   (this file)
```

The frontend and backend communicate over HTTP: the Vite dev server proxies
`/api/*` to `http://localhost:8000`, where the FastAPI app in
`backend/scaa/server.py` lives.

---

## Architecture at a Glance

```
        binary (PE / ELF / firmware)
              │
              │  ① CPG Extraction        (scaa/cpg)       Joern + r2pipe fallback
              ▼
         G_cpg  (AST + CFG + PDG)
              │
              │  ② Semantic Lifting      (scaa/semantic)  Teacher (DeepSeek-v3)
              │                                           → Joern Verifier
              │                                           → Student (Qwen3-7B QLoRA)
              ▼
         Annotated function  (blocks labelled in a 3-tier ICS domain)
              │
              │  ③ SSCKG Construction    (scaa/ssckg)     Φ_E  entity elevation
              │                                           Φ_R  typed relations (Σ_R)
              ▼
         G_ssckg  (compact typed knowledge graph)
              │
              │  ④ Graphormer Reasoning  (scaa/graphormer) domain-specific attention
              │                                            + PageRank risk diffusion
              ▼
         Node embeddings  +  composite risk scores
              │
              │  ⑤ APT Fingerprinting    (scaa/apt)        asymmetric cosine sim.
              │                                            + Youden-J threshold
              ▼
         PipelineResult  (alerts + ranked risk report)
```

---

## Setup

### 1 · Backend

```bash
cd backend
pip install -r requirements.txt          # or: pip install -e .

# Configure the LLM provider (once)
cp config/llm.example.yaml config/llm.yaml
# Edit config/llm.yaml — paste your API key, or set DEEPSEEK_API_KEY in env.

# Option A — run the pipeline from the CLI
python scripts/run_pipeline.py firmware.elf --config config/default.yaml

# Option B — start the REST server for the frontend
uvicorn scaa.server:app --host 0.0.0.0 --port 8000 --reload
```

Unit tests (no external services needed):

```bash
cd backend
pytest tests/ -v
```

### 2 · Frontend

```bash
cd frontend
npm install
npm run dev                              # http://localhost:5173
```

With the backend running on port 8000, the UI displays live data. When the
backend is offline, every page falls back to bundled mock data so the demo
remains fully interactive.

### 3 · End-to-end (both together)

From two terminals:

```bash
# terminal 1
cd backend && uvicorn scaa.server:app --port 8000 --reload

# terminal 2
cd frontend && npm run dev
```

Then open <http://localhost:5173>. The Dashboard shows a green banner when
the backend is reachable.

---

## Configuration

| File | Purpose |
|------|---------|
| `backend/config/default.yaml`       | Pipeline knobs — device, batch size, Joern host, Graphormer hyper-params, APT thresholds. |
| `backend/config/llm.yaml`           | **User-local** — LLM provider, URL, API key (gitignored). |
| `backend/config/llm.example.yaml`   | Template with DeepSeek / OpenAI / Qwen / Moonshot / local-vLLM profiles. |
| `backend/config/abstract_domain.yaml` | Human-readable view of the ICS 3-tier lattice. |
| `frontend/vite.config.ts`           | Dev-server proxy for `/api → localhost:8000`. |

Switching LLMs is a one-line edit — change `active:` in `config/llm.yaml` to
any of the bundled profiles (or add your own OpenAI-compatible endpoint).

---

## API Surface

The REST API (`backend/scaa/server.py`) mirrors the 5-module pipeline.
Every endpoint is exercised by the frontend's typed client
(`frontend/src/api/client.ts`).

| Method | Path                         | Purpose                                              |
|--------|------------------------------|------------------------------------------------------|
| GET    | `/api/health`                | Service + per-module availability                    |
| POST   | `/api/pipeline/run`          | Run the full 5-module pipeline on a binary path      |
| POST   | `/api/pipeline/upload`       | Upload a binary and run the pipeline                 |
| POST   | `/api/cpg/extract`           | Module 1 — extract CPG for a binary / function       |
| GET    | `/api/cpg/functions`         | List extractable functions for the cached binary     |
| POST   | `/api/semantic/annotate`     | Module 2 — reflexive-prompting annotation            |
| GET    | `/api/semantic/domain`       | The full 3-tier ICS abstract-domain lattice          |
| POST   | `/api/ssckg/transform`       | Module 3 — build the SSCKG for one function          |
| POST   | `/api/graphormer/infer`      | Module 4 — graph-level risk + node embeddings        |
| POST   | `/api/apt/detect`            | Module 5 — APT fingerprint matching                  |
| GET    | `/api/apt/fingerprints`      | List the APT fingerprint repository                  |
| GET    | `/api/testbed/status`        | InduGuard testbed topology + health                  |
| POST   | `/api/testbed/run`           | Run the bundled CVE regression suite                 |

All request bodies accept either camelCase or snake_case keys; responses are
always camelCase, matching `frontend/src/types/index.ts`.

---

## Large Files (Placeholders)

The following directories ship only as `.gitkeep` stubs because the actual
artifacts exceed several GB:

- `backend/models/qwen3_7b/`        — Qwen3-7B base weights (download from HuggingFace).
- `backend/models/graphormer/`      — trained checkpoint (produced by `train_graphormer.py`).
- `backend/data/apt_fingerprints/`  — populated by running the APT extraction pipeline.

---

## License & Citation

This code accompanies *Chapter 3* of the InduGuard manuscript.
See the manuscript for the full methodology and experimental results.
