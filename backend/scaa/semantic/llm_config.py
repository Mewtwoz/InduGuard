"""
LLM configuration loader.

Reads ``config/llm.yaml`` (or any path passed in) and returns the
currently-active provider profile as a dict.  Falls back gracefully when the
file is missing so that the rest of the pipeline keeps working with the
defaults baked into :class:`scaa.semantic.teacher.TeacherModel`.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

DEFAULT_LLM_CONFIG_PATH = "config/llm.yaml"


@dataclass
class LLMProfile:
    """Resolved LLM connection settings."""
    provider: str
    api_base: str
    api_key: str
    model: str
    temperature: float = 0.1
    max_tokens: int = 2048

    def as_kwargs(self) -> dict[str, Any]:
        """Return the kwargs accepted by :class:`TeacherModel`."""
        return {
            "api_base": self.api_base,
            "api_key": self.api_key,
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }


def load_llm_profile(
    path: str | os.PathLike | None = None,
    override_active: str | None = None,
) -> LLMProfile:
    """
    Load the active LLM profile from a YAML config file.

    Parameters
    ----------
    path             : path to the YAML file. Defaults to ``config/llm.yaml``.
    override_active  : if given, use this profile name instead of the file's ``active`` key.

    Returns
    -------
    LLMProfile — ready to splat into ``TeacherModel(**profile.as_kwargs())``.
    """
    cfg_path = Path(path or DEFAULT_LLM_CONFIG_PATH)

    if not cfg_path.exists():
        logger.warning(
            "LLM config '%s' not found — using built-in DeepSeek defaults + env var.",
            cfg_path,
        )
        return LLMProfile(
            provider="deepseek",
            api_base="https://api.deepseek.com/v1",
            api_key=os.environ.get("DEEPSEEK_API_KEY", ""),
            model="deepseek-chat",
        )

    with open(cfg_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}

    active = override_active or data.get("active", "deepseek")
    profiles = data.get("profiles", {})

    if active not in profiles:
        raise ValueError(
            f"LLM profile '{active}' not found in {cfg_path}. "
            f"Available: {sorted(profiles)}"
        )

    p = profiles[active]
    # Resolve API key: explicit value wins, otherwise fall back to the env var.
    api_key = p.get("api_key") or ""
    env_var = p.get("api_key_env") or ""
    if not api_key and env_var:
        api_key = os.environ.get(env_var, "")

    if not api_key:
        logger.warning(
            "LLM profile '%s' has no api_key set (checked file + env '%s'). "
            "API calls will fail until you paste a key.",
            active, env_var or "—",
        )

    return LLMProfile(
        provider=active,
        api_base=str(p.get("api_base", "")),
        api_key=api_key,
        model=str(p.get("model", "")),
        temperature=float(p.get("temperature", 0.1)),
        max_tokens=int(p.get("max_tokens", 2048)),
    )
