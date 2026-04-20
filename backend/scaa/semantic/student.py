"""
Student model — fine-tuned Qwen3-7B via QLoRA (§3.2.4 step 3).

Runs local inference for semantic lifting after QLoRA fine-tuning.
Falls back to a keyword-heuristic baseline when the model directory is
empty (placeholder mode for large-file environments).
"""

from __future__ import annotations
import json
import logging
import re
from pathlib import Path
from typing import Any

from .domain import AbstractDomain, get_domain

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Keyword-based heuristic baseline (no GPU required)
# ─────────────────────────────────────────────────────────────────────────────

_HEURISTIC_RULES: list[tuple[re.Pattern, str]] = [
    # Network
    (re.compile(r"socket|bind|listen|accept|connect", re.I),  "Socket_Init"),
    (re.compile(r"recv|recvfrom|read.*sock",          re.I),  "Raw_Recv"),
    (re.compile(r"send|sendto|write.*sock",            re.I),  "Raw_Send"),
    (re.compile(r"modbus|s7comm|dnp3|profinet|cip",   re.I),  "Protocol_Parse"),
    (re.compile(r"dns|gethost|resolv",                 re.I),  "DNS_Resolve"),
    # Memory
    (re.compile(r"malloc|calloc|realloc|new\b",       re.I),  "Buffer_Alloc"),
    (re.compile(r"memcpy|strcpy|strcat|sprintf",      re.I),  "Buffer_Copy"),
    (re.compile(r"\*ptr|\[.*\].*=|deref",             re.I),  "Pointer_Deref"),
    (re.compile(r"int.*\+|uint.*\-|overflow",         re.I),  "Integer_Op"),
    # Hardware / PLC
    (re.compile(r"coil.*write|write.*coil",           re.I),  "Coil_Write"),
    (re.compile(r"register.*read|read.*register",     re.I),  "Register_Read"),
    (re.compile(r"firmware|flash|update.*fw",         re.I),  "Firmware_Update"),
    (re.compile(r"watchdog|wdt",                      re.I),  "Watchdog_Control"),
    (re.compile(r"dma|direct.*memory",                re.I),  "DMA_Transfer"),
    # FileSystem
    (re.compile(r"fopen|open\(|creat\(",              re.I),  "File_Read"),
    (re.compile(r"fwrite|fputs|write\(",              re.I),  "File_Write"),
    (re.compile(r"realpath|canonicalize|\.\.\/",      re.I),  "Path_Resolve"),
    (re.compile(r"config|ini|yaml|json.*load",        re.I),  "Config_Parse"),
    # Cryptography
    (re.compile(r"keygen|generate.*key",              re.I),  "Key_Generate"),
    (re.compile(r"encrypt|decrypt|aes|des|rsa",       re.I),  "Cipher_Op"),
    (re.compile(r"rand\(\)|srand|prng|random",        re.I),  "PRNG_Sample"),
    (re.compile(r"ssl_verify|cert.*check|x509",       re.I),  "Cert_Verify"),
]


def _heuristic_label(code: str, domain: AbstractDomain) -> tuple[str, float]:
    for pattern, label in _HEURISTIC_RULES:
        if pattern.search(code):
            return label, 0.55  # heuristic confidence
    return domain.top, 0.30


# ─────────────────────────────────────────────────────────────────────────────
# Qwen3-7B student
# ─────────────────────────────────────────────────────────────────────────────

class StudentModel:
    """
    Loads the fine-tuned Qwen3-7B (QLoRA adapter merged) for local inference.

    If model_path is empty or the model files are absent (placeholder mode),
    falls back automatically to heuristic labelling.
    """

    def __init__(
        self,
        model_path: str = "models/qwen3_7b/",
        load_in_4bit: bool = True,
        domain: AbstractDomain | None = None,
        device: str = "cuda",
    ):
        self.domain = domain or get_domain()
        self.device = device
        self._model = None
        self._tokenizer = None
        self._heuristic_only = False

        model_dir = Path(model_path)
        has_model = any(
            (model_dir / f).exists()
            for f in ("config.json", "tokenizer.json", "model.safetensors")
        )

        if not has_model:
            logger.warning(
                "Qwen3-7B model files not found at '%s'. "
                "Using keyword-heuristic baseline.", model_path
            )
            self._heuristic_only = True
            return

        try:
            self._load_model(model_path, load_in_4bit)
        except Exception as exc:
            logger.error("Failed to load Qwen3-7B: %s — using heuristic fallback.", exc)
            self._heuristic_only = True

    def _load_model(self, model_path: str, load_in_4bit: bool) -> None:
        from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
        import torch

        quant_cfg = None
        if load_in_4bit:
            quant_cfg = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_compute_dtype=torch.float16,
                bnb_4bit_use_double_quant=True,
                bnb_4bit_quant_type="nf4",
            )

        self._tokenizer = AutoTokenizer.from_pretrained(model_path)
        self._model = AutoModelForCausalLM.from_pretrained(
            model_path,
            quantization_config=quant_cfg,
            device_map="auto",
        )
        self._model.eval()
        logger.info("Loaded Qwen3-7B from %s", model_path)

    # ── inference ─────────────────────────────────────────────────────────────

    def annotate(
        self,
        function_name: str,
        decompiled_code: str,
        max_new_tokens: int = 512,
    ) -> list[dict[str, Any]]:
        """
        Annotate basic blocks of a decompiled function.
        Returns list of {"block_id", "label", "confidence"} dicts.
        """
        if self._heuristic_only:
            return self._heuristic_annotate(decompiled_code)
        return self._llm_annotate(function_name, decompiled_code, max_new_tokens)

    def _heuristic_annotate(self, code: str) -> list[dict]:
        blocks = _split_to_blocks(code)
        results = []
        for i, block in enumerate(blocks):
            label, conf = _heuristic_label(block, self.domain)
            results.append({"block_id": i, "label": label, "confidence": conf})
        return results

    def _llm_annotate(
        self, function_name: str, code: str, max_new_tokens: int
    ) -> list[dict]:
        import torch

        prompt = _build_student_prompt(function_name, code)
        inputs = self._tokenizer(prompt, return_tensors="pt").to(self.device)

        with torch.no_grad():
            output_ids = self._model.generate(
                **inputs,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                pad_token_id=self._tokenizer.eos_token_id,
            )

        generated = self._tokenizer.decode(
            output_ids[0][inputs["input_ids"].shape[1]:],
            skip_special_tokens=True,
        )
        return _parse_student_output(generated, self.domain)


def _split_to_blocks(code: str, lines_per_block: int = 8) -> list[str]:
    """Naively split decompiled code into ~8-line pseudo-blocks."""
    lines = code.splitlines()
    return [
        "\n".join(lines[i:i + lines_per_block])
        for i in range(0, len(lines), lines_per_block)
    ] or [code]


def _build_student_prompt(function_name: str, code: str) -> str:
    return (
        f"<|im_start|>system\nYou are a binary security analyst for ICS systems. "
        f"Label each basic block with a security domain label. Output JSON only.<|im_end|>\n"
        f"<|im_start|>user\nFunction: {function_name}\n\n{code}\n\n"
        f'Output JSON: {{"blocks": [{{"block_id": 0, "label": "...", "confidence": 0.0}}, ...]}}'
        f"<|im_end|>\n<|im_start|>assistant\n"
    )


def _parse_student_output(text: str, domain: AbstractDomain) -> list[dict]:
    try:
        data = json.loads(text)
        blocks = data.get("blocks", [])
        for b in blocks:
            if b.get("label") not in domain:
                b["label"] = domain.top
        return blocks
    except json.JSONDecodeError:
        return []
