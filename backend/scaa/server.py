"""
scaa/server.py
==============
FastAPI REST server exposing the SCAA pipeline and individual modules.

Endpoint paths, payload keys and response shapes match the front-end
(`vuldetect_Front-end`) — all JSON is camelCase so the TS types in
``src/types/index.ts`` deserialise directly.

Start:
    uvicorn scaa.server:app --host 0.0.0.0 --port 8000 --reload
"""

from __future__ import annotations

import asyncio
import logging
import os
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

from .pipeline import SCAAPipeline, PipelineResult

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------
app = FastAPI(
    title="VulDetectPro — SCAA API",
    description="Supply Chain Analysis Agent for ICS vulnerability detection",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

_CONFIG_PATH = os.environ.get("SCAA_CONFIG", "config/default.yaml")
_pipeline: Optional[SCAAPipeline] = None
# Simple per-process cache so the front-end can call function-scoped endpoints
# (which only know ``functionName``) after an initial binary has been loaded.
_binary_cache: dict[str, str] = {}


def _get_pipeline() -> SCAAPipeline:
    global _pipeline
    if _pipeline is None:
        _pipeline = SCAAPipeline.from_config(_CONFIG_PATH)
    return _pipeline


def _resolve_binary(binary_path: str | None) -> str:
    """Fall back to the most-recently analysed binary when the client omits it."""
    if binary_path:
        _binary_cache["last"] = binary_path
        return binary_path
    last = _binary_cache.get("last")
    if last is None:
        raise HTTPException(
            status_code=400,
            detail="No binary specified and no previous binary cached. "
                   "Call /api/pipeline/run or /api/cpg/extract first.",
        )
    return last


# ---------------------------------------------------------------------------
# Request models (accept both snake_case and camelCase thanks to alias)
# ---------------------------------------------------------------------------
class _CamelModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True)


class AnalysisRequest(_CamelModel):
    binary_path: str = Field(alias="binaryPath")
    max_functions: int = Field(default=50, ge=1, le=200, alias="maxFunctions")


class CPGRequest(_CamelModel):
    binary_path: str = Field(alias="binaryPath")
    function_name: Optional[str] = Field(default=None, alias="functionName")


class FunctionRequest(_CamelModel):
    function_name: str = Field(alias="functionName")
    binary_path: Optional[str] = Field(default=None, alias="binaryPath")


# ---------------------------------------------------------------------------
# Health / status
# ---------------------------------------------------------------------------
@app.get("/api/health")
async def health():
    """Service health and module availability."""
    pipe = _get_pipeline()
    return {
        "status": "ok",
        "version": "1.0.0",
        "modules": {
            "cpgExtractor":   pipe.extractor is not None,
            "semanticLifter": pipe.prompter is not None,
            "ssckgBuilder":   pipe.transformer is not None,
            "graphormer":     pipe.graphormer is not None,
            "aptDetector":    pipe.apt_detector is not None,
        },
    }


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------
@app.post("/api/pipeline/run")
async def run_pipeline(req: AnalysisRequest):
    """Run the full 5-module pipeline on a binary file path."""
    path = Path(req.binary_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Binary not found: {req.binary_path}")
    _binary_cache["last"] = str(path)

    loop = asyncio.get_event_loop()
    result: PipelineResult = await loop.run_in_executor(
        None, _get_pipeline().run, str(path)
    )

    return {
        "binaryPath":         result.binary_path,
        "functionsAnalysed":  len(result.functions),
        "vulnerableFunctions": len(result.vulnerable_functions),
        "maxRisk":            round(result.max_risk, 4),
        "aptAlerts":          len(result.apt_alerts),
        "totalLatencyMs":     round(result.total_latency_ms, 1),
        "error":              result.error,
        "functions": [
            {
                "functionName":  f.function_name,
                "binaryPath":    f.binary_path,
                "isVulnerable":  f.is_vulnerable,
                "riskScore":     round(f.risk_score, 4),
                "topEntities":   f.top_entities,
                "aptAlerts":     [_alert_to_dict(a) for a in f.apt_alerts],
                "latencyMs":     round(f.latency_ms, 1),
            }
            for f in result.functions
        ],
    }


@app.post("/api/pipeline/upload")
async def upload_and_run(file: UploadFile = File(...)):
    """Upload a binary, save to a temp file, then run the pipeline."""
    suffix = Path(file.filename or "binary").suffix or ".bin"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(await file.read())
        tmp_path = tmp.name
    _binary_cache["last"] = tmp_path

    try:
        loop = asyncio.get_event_loop()
        result: PipelineResult = await loop.run_in_executor(
            None, _get_pipeline().run, tmp_path
        )
        return {
            "binaryPath":         result.binary_path,
            "functionsAnalysed":  len(result.functions),
            "vulnerableFunctions": len(result.vulnerable_functions),
            "maxRisk":            round(result.max_risk, 4),
            "aptAlerts":          len(result.apt_alerts),
            "totalLatencyMs":     round(result.total_latency_ms, 1),
        }
    finally:
        Path(tmp_path).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Module 1: CPG
# ---------------------------------------------------------------------------
@app.post("/api/cpg/extract")
async def extract_cpg(req: CPGRequest):
    """Extract the CPG for a binary (optionally filtered to one function)."""
    pipe = _get_pipeline()
    path = Path(req.binary_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Binary not found: {req.binary_path}")
    _binary_cache["last"] = str(path)

    loop = asyncio.get_event_loop()
    cpgs = await loop.run_in_executor(
        None, lambda: list(pipe.extractor.extract(str(path)))
    )

    if req.function_name:
        cpgs = [c for c in cpgs if c.function_name == req.function_name]
        if not cpgs:
            raise HTTPException(
                status_code=404,
                detail=f"Function '{req.function_name}' not found",
            )

    if req.function_name and len(cpgs) == 1:
        cpg = cpgs[0]
        return _cpg_to_dict(cpg)

    return {
        "binaryPath": str(path),
        "functions": [_cpg_to_dict(cpg) for cpg in cpgs],
    }


@app.get("/api/cpg/functions")
async def list_functions(binary_path: Optional[str] = None,
                          binaryPath: Optional[str] = None):
    """List all function names extractable from a binary (camel + snake query params)."""
    resolved = _resolve_binary(binary_path or binaryPath)
    pipe = _get_pipeline()

    loop = asyncio.get_event_loop()
    cpgs = await loop.run_in_executor(
        None, lambda: list(pipe.extractor.extract(resolved))
    )
    return [c.function_name for c in cpgs]


# ---------------------------------------------------------------------------
# Module 2: Semantic Lifting
# ---------------------------------------------------------------------------
@app.post("/api/semantic/annotate")
async def annotate_function(req: FunctionRequest):
    """Run reflexive prompting on a single function from a binary."""
    resolved = _resolve_binary(req.binary_path)
    pipe = _get_pipeline()

    loop = asyncio.get_event_loop()

    def _run():
        cpgs = list(pipe.extractor.extract(resolved))
        target = next((c for c in cpgs if c.function_name == req.function_name), None)
        if target is None:
            return None
        from .pipeline import _cpg_to_pseudocode  # local helper
        decompiled = _cpg_to_pseudocode(target)
        return pipe.prompter.annotate(target, decompiled)

    annotated = await loop.run_in_executor(None, _run)
    if annotated is None:
        raise HTTPException(status_code=404,
                            detail=f"Function not found: {req.function_name}")

    return {
        "binaryPath":     annotated.binary_path,
        "functionName":   annotated.function_name,
        "verifiedBlocks": [_block_to_camel(b, "SAT") for b in annotated.verified_blocks],
        "rejectedBlocks": [_block_to_camel(b, "UNSAT") for b in annotated.rejected_blocks],
        "evr":            round(annotated.rejection_rate, 4),
    }


@app.get("/api/semantic/domain")
async def get_domain():
    """Return the full 3-tier abstract domain lattice."""
    from .semantic.domain import get_domain as _gd
    domain = _gd()
    nodes = [
        {
            "id":     n.label,
            "tier":   n.tier,
            "parent": n.parent,
            "cwe":    list(n.cwe),
        }
        for n in domain._nodes.values()
    ]
    return {"nodes": nodes, "size": len(nodes)}


# ---------------------------------------------------------------------------
# Module 3: SSCKG
# ---------------------------------------------------------------------------
@app.post("/api/ssckg/transform")
async def transform_ssckg(req: FunctionRequest):
    """Build the SSCKG for a single annotated function."""
    resolved = _resolve_binary(req.binary_path)
    pipe = _get_pipeline()

    loop = asyncio.get_event_loop()

    def _run():
        cpgs = list(pipe.extractor.extract(resolved))
        target = next((c for c in cpgs if c.function_name == req.function_name), None)
        if target is None:
            return None
        from .pipeline import _cpg_to_pseudocode
        decompiled = _cpg_to_pseudocode(target)
        annotated = pipe.prompter.annotate(target, decompiled)
        return pipe.transformer.transform(target, annotated)

    ssckg = await loop.run_in_executor(None, _run)
    if ssckg is None:
        raise HTTPException(status_code=404, detail="Function not found")

    return _ssckg_to_dict(ssckg, resolved)


# ---------------------------------------------------------------------------
# Module 4: Graphormer / Risk
# ---------------------------------------------------------------------------
@app.post("/api/graphormer/infer")
async def graphormer_infer(req: FunctionRequest):
    """Compute Graphormer-based composite risk scores for a function."""
    resolved = _resolve_binary(req.binary_path)
    pipe = _get_pipeline()

    loop = asyncio.get_event_loop()

    def _run():
        t0 = time.perf_counter()
        cpgs = list(pipe.extractor.extract(resolved))
        target = next((c for c in cpgs if c.function_name == req.function_name), None)
        if target is None:
            return None
        from .pipeline import _cpg_to_pseudocode
        decompiled = _cpg_to_pseudocode(target)
        annotated = pipe.prompter.annotate(target, decompiled)
        ssckg = pipe.transformer.transform(target, annotated)
        node_embs, graph_risk = pipe._graphormer_infer(ssckg)
        pipe.risk_scorer.compute(ssckg, node_embs, pipe.label_vocab)

        top_entities = sorted(
            ssckg.entities, key=lambda e: e.composite_risk, reverse=True,
        )[:5]
        latency = (time.perf_counter() - t0) * 1000
        return {
            "binaryPath":        resolved,
            "functionName":      req.function_name,
            "isVulnerable":      bool(graph_risk >= pipe.risk_threshold),
            "graphRisk":         round(float(graph_risk), 4),
            "nodeEmbeddingDim":  int(node_embs.shape[-1]) if node_embs.ndim else 0,
            "latencyMs":         round(latency, 1),
            "topEntities": [
                {
                    "entityId":      e.entity_id,
                    "entityName":    e.name,
                    "label":         e.behavior_label,
                    "inherentRisk":  round(e.inherent_risk, 4),
                    "compositeRisk": round(e.composite_risk, 4),
                    "cveMatches":    e.cve_matches,
                }
                for e in top_entities
            ],
        }

    out = await loop.run_in_executor(None, _run)
    if out is None:
        raise HTTPException(status_code=404, detail="Function not found")
    return out


# ---------------------------------------------------------------------------
# Module 5: APT Detection
# ---------------------------------------------------------------------------
@app.post("/api/apt/detect")
async def detect_apt(req: FunctionRequest):
    """Run APT fingerprint matching for a function's embeddings."""
    resolved = _resolve_binary(req.binary_path)
    pipe = _get_pipeline()

    loop = asyncio.get_event_loop()

    def _run():
        import numpy as np
        cpgs = list(pipe.extractor.extract(resolved))
        target = next((c for c in cpgs if c.function_name == req.function_name), None)
        if target is None:
            return None
        from .pipeline import _cpg_to_pseudocode
        decompiled = _cpg_to_pseudocode(target)
        annotated = pipe.prompter.annotate(target, decompiled)
        ssckg = pipe.transformer.transform(target, annotated)
        node_embs, _ = pipe._graphormer_infer(ssckg)
        emb_np = (node_embs.cpu().numpy()
                  if hasattr(node_embs, "cpu") and node_embs.shape[0] > 0
                  else np.zeros((1, 256), dtype=np.float32))
        return pipe.apt_detector.detect(resolved, emb_np)

    alerts = await loop.run_in_executor(None, _run)
    if alerts is None:
        raise HTTPException(status_code=404, detail="Function not found")

    return [_alert_to_dict(a) for a in alerts]


@app.get("/api/apt/fingerprints")
async def list_fingerprints():
    """List all APT fingerprints in the repository."""
    pipe = _get_pipeline()
    fps = pipe.apt_detector.repository.all()
    return [
        {
            "aptId":           fp.apt_id,
            "family":          fp.family,
            "description":     fp.description,
            "mitreTechniques": list(fp.metadata.get("mitre_techniques", [])),
            "cve":             list(fp.metadata.get("cve", [])),
            "hasEmbeddings":   fp.is_ready(),
            "entityCount":     fp.num_entities,
        }
        for fp in fps
    ]


# ---------------------------------------------------------------------------
# Test platform
# ---------------------------------------------------------------------------
_TESTBED_NODES = [
    {"id": "attacker",  "label": "Attacker VM",           "type": "attacker",  "ip": "10.0.0.99", "status": "online", "x": 50,  "y": 200},
    {"id": "gw",        "label": "ICS Gateway",           "type": "gateway",   "ip": "10.0.1.1",  "status": "online", "x": 200, "y": 200},
    {"id": "hmi1",      "label": "Siemens WinCC",         "type": "hmi",       "ip": "10.0.1.10", "status": "online", "x": 350, "y": 100},
    {"id": "hmi2",      "label": "AVEVA InTouch",         "type": "hmi",       "ip": "10.0.1.11", "status": "online", "x": 350, "y": 200},
    {"id": "plc1",      "label": "S7-1200 PLC",           "type": "plc",       "ip": "10.0.2.1",  "status": "online", "x": 520, "y": 50},
    {"id": "plc2",      "label": "Rockwell ControlLogix", "type": "plc",       "ip": "10.0.2.2",  "status": "online", "x": 520, "y": 175},
    {"id": "plc3",      "label": "Schneider M340",        "type": "plc",       "ip": "10.0.2.3",  "status": "online", "x": 520, "y": 300},
    {"id": "historian", "label": "OSIsoft PI",            "type": "historian", "ip": "10.0.1.20", "status": "online", "x": 350, "y": 330},
]
_TESTBED_LINKS = [
    {"src": "attacker", "dst": "gw",        "protocol": "TCP"},
    {"src": "gw",       "dst": "hmi1",      "protocol": "HTTP"},
    {"src": "gw",       "dst": "hmi2",      "protocol": "HTTP"},
    {"src": "gw",       "dst": "historian", "protocol": "OPC-UA"},
    {"src": "hmi1",     "dst": "plc1",      "protocol": "S7comm"},
    {"src": "hmi2",     "dst": "plc2",      "protocol": "EtherNet/IP"},
    {"src": "hmi2",     "dst": "plc3",      "protocol": "Modbus"},
]


@app.get("/api/testbed/status")
async def testbed_status():
    """Return testbed topology + health."""
    return {
        "online": True,
        "nodes": _TESTBED_NODES,
        "links": _TESTBED_LINKS,
    }


@app.post("/api/testbed/run")
async def testbed_run():
    """
    Run the built-in CVE regression test-suite against the loaded pipeline.
    For now returns a seeded static suite so the front-end TestPlatform page
    can render. Wire up a real runner by iterating over data/golden_set.jsonl.
    """
    cve_suite = [
        {"cveId": "CVE-2017-13099", "family": "Stuxnet",  "category": "Protocol Fuzzing",
         "vendor": "Siemens",      "cwe": "CWE-121",  "severity": "high",    "status": "pending"},
        {"cveId": "CVE-2020-15782", "family": "Triton",   "category": "SCADA/HMI",
         "vendor": "Schneider",    "cwe": "CWE-787",  "severity": "critical","status": "pending"},
        {"cveId": "CVE-2018-8872",  "family": "HAVEX",    "category": "APT",
         "vendor": "Rockwell",     "cwe": "CWE-119",  "severity": "high",    "status": "pending"},
        {"cveId": "CVE-2019-6543",  "family": "BlackEnergy", "category": "Auth & Crypto",
         "vendor": "AVEVA",        "cwe": "CWE-287",  "severity": "medium",  "status": "pending"},
    ]
    return cve_suite


# ---------------------------------------------------------------------------
# Response helpers
# ---------------------------------------------------------------------------
def _cpg_to_dict(cpg) -> dict:
    return {
        "binaryPath":   cpg.binary_path,
        "functionName": cpg.function_name,
        "nodeCount":    len(cpg.nodes),
        "edgeCount":    len(cpg.edges),
        "nodes": [
            {
                "id":     n.node_id,
                "label":  n.label,
                "code":   (n.code or "")[:200],
                "opcode": n.opcode,
                "line":   n.line_number,
            }
            for n in cpg.nodes
        ],
        "edges": [
            {
                "src":   e.src,
                "dst":   e.dst,
                "kind":  e.kind.value,
                "label": e.label,
            }
            for e in cpg.edges
        ],
    }


def _ssckg_to_dict(ssckg, binary_path: str) -> dict:
    return {
        "binaryPath": binary_path,
        "entities": [
            {
                "id":             e.entity_id,
                "name":           e.name,
                "behaviorLabel":  e.behavior_label,
                "tier":           e.behavior_tier,
                "description":    e.description,
                "inherentRisk":   round(e.inherent_risk, 4),
                "compositeRisk":  round(e.composite_risk, 4),
                "cveMatches":     e.cve_matches,
            }
            for e in ssckg.entities
        ],
        "relations": [
            {
                "src":      r.src,
                "dst":      r.dst,
                "type":     r.relation_type.value,
                "weight":   r.weight,
                "evidence": r.evidence,
            }
            for r in ssckg.relations
        ],
    }


def _block_to_camel(block: dict[str, Any], verdict: str) -> dict:
    return {
        "blockId":    block.get("block_id", 0),
        "label":      block.get("label", "Unknown_Behavior"),
        "tier":       block.get("tier", 1),
        "confidence": block.get("confidence", 0.0),
        "rationale":  block.get("rationale", ""),
        "verdict":    block.get("verdict", verdict),
    }


def _alert_to_dict(alert) -> dict:
    return {
        "binaryPath": alert.binary_path,
        "aptId":      alert.apt_id,
        "family":     alert.family,
        "severity":   alert.severity,
        "similarity": round(alert.similarity, 4),
        "tauApt":     round(alert.tau_apt, 4),
        "timestamp":  datetime.now(timezone.utc).isoformat(),
    }
