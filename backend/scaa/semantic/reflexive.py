"""
Reflexive Prompting — Teacher → Verifier → Student loop (§3.2.4).

Orchestrates:
  1. Teacher (DeepSeek-v3) generates initial block annotations.
  2. Joern Verifier checks data-flow claims → accepts/rejects.
  3. Verified pairs accumulate into training corpus for QLoRA fine-tuning.
"""

from __future__ import annotations
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..cpg.schema import CPGraph
from .teacher import TeacherModel
from .verifier import JoernVerifier, Verdict
from .student import StudentModel

logger = logging.getLogger(__name__)


@dataclass
class AnnotatedFunction:
    """Output of the full reflexive prompting loop for one function."""
    binary_path: str
    function_name: str
    decompiled_code: str
    verified_blocks: list[dict[str, Any]] = field(default_factory=list)
    rejected_blocks: list[dict[str, Any]] = field(default_factory=list)

    @property
    def rejection_rate(self) -> float:
        total = len(self.verified_blocks) + len(self.rejected_blocks)
        return len(self.rejected_blocks) / total if total > 0 else 0.0

    def to_training_pair(self) -> dict:
        """Serialise for QLoRA training corpus (instruction→label pair)."""
        return {
            "binary": self.binary_path,
            "function": self.function_name,
            "code": self.decompiled_code,
            "labels": [
                {"block_id": b["block_id"], "label": b["label"]}
                for b in self.verified_blocks
            ],
        }


class ReflexivePrompter:
    """
    Drives the teacher–verifier–student loop.

    Usage
    -----
    prompter = ReflexivePrompter.from_config(cfg)
    for cpg in cpgs:
        annotated = prompter.process(cpg, decompiled_code)
        corpus.append(annotated.to_training_pair())
    prompter.save_corpus(corpus, "data/training_corpus.jsonl")
    """

    def __init__(
        self,
        teacher: TeacherModel,
        verifier: JoernVerifier,
        student: StudentModel | None = None,
    ):
        self.teacher = teacher
        self.verifier = verifier
        self.student = student
        self._total_blocks = 0
        self._rejected_blocks = 0

    @classmethod
    def from_config(cls, cfg: dict) -> "ReflexivePrompter":
        sem = cfg.get("semantic", {})

        # Prefer the dedicated config/llm.yaml when available; fall back to
        # the legacy inline keys in default.yaml for backward compatibility.
        llm_cfg_path = sem.get("llm_config", "config/llm.yaml")
        llm_profile = sem.get("llm_profile")  # optional override of `active`
        try:
            teacher = TeacherModel.from_llm_config(
                path=llm_cfg_path,
                profile=llm_profile,
            )
        except Exception as exc:  # noqa: BLE001 — keep the pipeline loadable
            logger.warning("LLM config load failed (%s); using inline defaults.", exc)
            teacher = TeacherModel(
                api_base=sem.get("teacher_api_base", "https://api.deepseek.com/v1"),
                model=sem.get("teacher_model", "deepseek-chat"),
            )

        cpg_cfg = cfg.get("cpg", {})
        verifier = JoernVerifier(
            joern_host=cpg_cfg.get("joern_host", "localhost"),
            joern_port=cpg_cfg.get("joern_port", 8080),
        )
        student = StudentModel(
            model_path=sem.get("student_model_path", "models/qwen3_7b/"),
            load_in_4bit=sem.get("student_load_in_4bit", True),
        )
        return cls(teacher=teacher, verifier=verifier, student=student)

    # ── inference path (no training) ─────────────────────────────────────────

    def annotate(self, cpg: CPGraph, decompiled_code: str) -> AnnotatedFunction:
        """
        Run the full teacher→verifier pipeline on one function.
        Uses the student if available, otherwise falls back to teacher output.
        """
        fn = cpg.function_name
        bp = cpg.binary_path

        # Step 1: student annotation (fast, local)
        if self.student is not None:
            blocks = self.student.annotate(fn, decompiled_code)
            if blocks:
                return AnnotatedFunction(
                    binary_path=bp,
                    function_name=fn,
                    decompiled_code=decompiled_code,
                    verified_blocks=blocks,
                )

        # Step 2: teacher + verifier (slower, API call)
        return self.process(cpg, decompiled_code)

    # ── training data generation path ────────────────────────────────────────

    def process(self, cpg: CPGraph, decompiled_code: str) -> AnnotatedFunction:
        """
        Full teacher → verifier cycle for one function.
        Produces verified/rejected splits and updates global rejection stats.
        """
        fn = cpg.function_name
        bp = cpg.binary_path

        predecessors = self._extract_predecessors(cpg)
        callees = self._extract_callees(cpg)

        teacher_blocks = self.teacher.annotate(
            function_name=fn,
            binary_path=bp,
            decompiled_code=decompiled_code,
            predecessors=predecessors,
            callees=callees,
        )

        if not teacher_blocks:
            logger.warning("Teacher returned no annotations for %s::%s", bp, fn)
            return AnnotatedFunction(bp, fn, decompiled_code)

        verified, rejected = self.verifier.verify_annotations(teacher_blocks, cpg)

        self._total_blocks += len(teacher_blocks)
        self._rejected_blocks += len(rejected)

        logger.debug(
            "%s::%s — %d verified, %d rejected (%.1f%%)",
            bp, fn, len(verified), len(rejected),
            100 * len(rejected) / max(1, len(teacher_blocks)),
        )

        return AnnotatedFunction(
            binary_path=bp,
            function_name=fn,
            decompiled_code=decompiled_code,
            verified_blocks=verified,
            rejected_blocks=rejected,
        )

    @property
    def global_rejection_rate(self) -> float:
        return self._rejected_blocks / max(1, self._total_blocks)

    def save_corpus(self, corpus: list[AnnotatedFunction], path: str) -> None:
        """Write training corpus to JSONL (one function per line)."""
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w") as f:
            for item in corpus:
                f.write(json.dumps(item.to_training_pair()) + "\n")
        logger.info("Saved %d training pairs to %s", len(corpus), path)

    # ── helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _extract_predecessors(cpg: CPGraph) -> list[str]:
        call_edges = cpg.call_edges()
        pred_ids = {e.src for e in call_edges}
        return [
            cpg.get_node(nid).code
            for nid in pred_ids
            if cpg.get_node(nid) is not None
        ][:5]  # limit to 5 predecessors

    @staticmethod
    def _extract_callees(cpg: CPGraph) -> list[str]:
        call_edges = cpg.call_edges()
        callee_ids = {e.dst for e in call_edges}
        return [
            cpg.get_node(nid).code
            for nid in callee_ids
            if cpg.get_node(nid) is not None
        ][:10]
