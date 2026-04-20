"""
Teacher model — DeepSeek-v3 via OpenAI-compatible API (§3.2 §3.2.4).

Receives a decompiled function + its CPG context and produces an initial
semantic summary: a mapping from each basic block to a label in  A.
"""

from __future__ import annotations
import json
import logging
import os
from typing import Any

from openai import OpenAI

from .domain import AbstractDomain, get_domain
from .llm_config import LLMProfile, load_llm_profile

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = """\
You are a binary security analyst specialising in Industrial Control Systems (ICS).
Your task is to map each basic block of a decompiled function to a security-relevant
behavioural label from the following three-tier ICS abstract domain.

Abstract domain tiers:
  Tier-1 (Macro): Network | Memory | Hardware_PLC | FileSystem | Cryptography
  Tier-2 (Action): e.g. Socket_Init, Protocol_Parse, Coil_Write, Buffer_Copy, ...
  Tier-3 (Risk):  e.g. Unbounded_Protocol_Parse, Unauthenticated_Coil_Write, ...

Rules:
  1. Prefer the most specific (Tier-3) label that is justified by the code.
  2. If evidence is insufficient for Tier-3, use Tier-2. If insufficient for Tier-2, use Tier-1.
  3. If no behavioural label fits, use "Unknown_Behavior".
  4. Output ONLY valid JSON — no prose, no markdown fences.
"""

_USER_TEMPLATE = """\
[Context: Control Flow Predecessors]
{predecessors}

[Context: Callee Signatures]
{callees}

[Instruction: Map to Domain A]
Analyse the following decompiled function and map each basic block to a label.

Function name: {function_name}
Binary: {binary_path}

Decompiled code:
{code}

[Constraint: Output strict JSON]
Return a JSON object with one key "blocks": a list of objects, each with:
  - "block_id": integer index of the basic block
  - "label": the domain label string
  - "confidence": float [0.0, 1.0]
  - "rationale": one-sentence justification (max 20 words)
"""


class TeacherModel:
    """
    Wraps the DeepSeek-v3 teacher model for semantic lifting.

    Parameters
    ----------
    api_key   : DeepSeek API key (falls back to DEEPSEEK_API_KEY env var)
    api_base  : base URL for the OpenAI-compat endpoint
    model     : model identifier string
    domain    : AbstractDomain lattice for label validation
    """

    def __init__(
        self,
        api_key: str | None = None,
        api_base: str = "https://api.deepseek.com/v1",
        model: str = "deepseek-chat",
        domain: AbstractDomain | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ):
        self.model = model
        self.domain = domain or get_domain()
        self.temperature = temperature
        self.max_tokens = max_tokens
        key = api_key or os.environ.get("DEEPSEEK_API_KEY", "")
        self.api_base = api_base
        self.client = OpenAI(api_key=key, base_url=api_base)

    # ── constructors ──────────────────────────────────────────────────────────

    @classmethod
    def from_llm_config(
        cls,
        path: str | None = None,
        profile: str | None = None,
        domain: AbstractDomain | None = None,
    ) -> "TeacherModel":
        """Build a TeacherModel from ``config/llm.yaml`` (or an alt path)."""
        p: LLMProfile = load_llm_profile(path=path, override_active=profile)
        logger.info("Teacher using LLM profile '%s' (%s @ %s)",
                    p.provider, p.model, p.api_base)
        return cls(domain=domain, **p.as_kwargs())

    def annotate(
        self,
        function_name: str,
        binary_path: str,
        decompiled_code: str,
        predecessors: list[str] | None = None,
        callees: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """
        Produce semantic block annotations for one function.

        Returns a list of dicts:
            [{"block_id": int, "label": str, "confidence": float, "rationale": str}, ...]
        Labels are validated against  A  and coerced upward if unknown.
        """
        user_msg = _USER_TEMPLATE.format(
            predecessors="\n".join(predecessors or ["(none)"]),
            callees="\n".join(callees or ["(none)"]),
            function_name=function_name,
            binary_path=binary_path,
            code=decompiled_code,
        )

        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user",   "content": user_msg},
            ],
            temperature=self.temperature,
            max_tokens=self.max_tokens,
            response_format={"type": "json_object"},
        )

        raw_json = response.choices[0].message.content
        try:
            data = json.loads(raw_json)
            blocks = data.get("blocks", [])
        except json.JSONDecodeError:
            logger.warning("Teacher returned invalid JSON for %s::%s",
                           binary_path, function_name)
            return []

        return [self._validate_block(b) for b in blocks]

    def _validate_block(self, block: dict) -> dict:
        label = block.get("label", "Unknown_Behavior")
        if label not in self.domain:
            parent = self.domain.parent_of(label) or self.domain.top
            logger.debug("Unknown label '%s' → coercing to '%s'", label, parent)
            block["label"] = parent
            block["confidence"] = block.get("confidence", 0.5) * 0.7
        return block
