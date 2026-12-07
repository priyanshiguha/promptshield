"""Environment-driven deployment configuration and upstream OpenAI-compatible proxy adapter."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional

from llm_shield.models import DLPAction, SecurityPolicy


def _parse_float(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    return float(raw)


def _parse_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    return int(raw)


def _parse_bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _parse_dlp_action(env: Mapping[str, str], key: str, default: DLPAction) -> DLPAction:
    raw = env.get(key)
    if raw is None or not raw.strip():
        return default
    return DLPAction(raw.strip().lower())


@dataclass
class DeploymentConfig:
    """Runtime server, policy, and upstream LLM settings loaded from environment."""

    host: str = "127.0.0.1"
    port: int = 8080
    api_key: Optional[str] = None
    max_body_bytes: int = 1_048_576  # 1 MiB
    system_prompt: str = "You are a helpful enterprise assistant."
    upstream_url: Optional[str] = None
    upstream_api_key: Optional[str] = None
    upstream_model: str = "gpt-4o-mini"
    upstream_timeout_s: float = 30.0
    policy: SecurityPolicy = field(default_factory=SecurityPolicy)


def load_config_from_env(environ: Optional[Mapping[str, str]] = None) -> DeploymentConfig:
    """Load DeploymentConfig from environment variables."""
    env = os.environ if environ is None else environ

    allowed_domains = [
        d.strip()
        for d in env.get("LLM_SHIELD_ALLOWED_EXFIL_DOMAINS", "").split(",")
        if d.strip()
    ]

    policy = SecurityPolicy(
        block_threshold=_parse_float(env, "LLM_SHIELD_BLOCK_THRESHOLD", 0.65),
        challenge_threshold=_parse_float(env, "LLM_SHIELD_CHALLENGE_THRESHOLD", 0.45),
        indirect_injection_threshold=_parse_float(env, "LLM_SHIELD_INDIRECT_THRESHOLD", 0.50),
        input_dlp_action=_parse_dlp_action(env, "LLM_SHIELD_INPUT_DLP_ACTION", DLPAction.REDACT),
        output_dlp_action=_parse_dlp_action(env, "LLM_SHIELD_OUTPUT_DLP_ACTION", DLPAction.REDACT),
        block_on_secret_leak=_parse_bool(env, "LLM_SHIELD_BLOCK_ON_SECRET_LEAK", False),
        block_on_system_prompt_leak=_parse_bool(env, "LLM_SHIELD_BLOCK_ON_SYSTEM_PROMPT_LEAK", True),
        block_on_canary_leak=_parse_bool(env, "LLM_SHIELD_BLOCK_ON_CANARY_LEAK", True),
        block_on_exfiltration=_parse_bool(env, "LLM_SHIELD_BLOCK_ON_EXFILTRATION", True),
        allowed_exfil_domains=allowed_domains,
        audit_log_path=env.get("LLM_SHIELD_AUDIT_LOG_PATH") or None,
    )

    # Support standard PaaS PORT env var first, then LLM_SHIELD_PORT
    port = _parse_int(env, "PORT", _parse_int(env, "LLM_SHIELD_PORT", 8080))
    host = env.get("LLM_SHIELD_HOST") or env.get("HOST") or "127.0.0.1"

    return DeploymentConfig(
        host=host,
        port=port,
        api_key=env.get("LLM_SHIELD_API_KEY") or None,
        max_body_bytes=_parse_int(env, "LLM_SHIELD_MAX_BODY_BYTES", 1_048_576),
        system_prompt=env.get("LLM_SHIELD_SYSTEM_PROMPT")
        or "You are a helpful enterprise assistant.",
        upstream_url=env.get("LLM_SHIELD_UPSTREAM_URL") or None,
        upstream_api_key=env.get("LLM_SHIELD_UPSTREAM_API_KEY") or None,
        upstream_model=env.get("LLM_SHIELD_UPSTREAM_MODEL") or "gpt-4o-mini",
        upstream_timeout_s=_parse_float(env, "LLM_SHIELD_UPSTREAM_TIMEOUT_S", 30.0),
        policy=policy,
    )


def build_upstream_llm_fn(
    config: DeploymentConfig,
    urlopen_fn: Callable[..., object] = urllib.request.urlopen,
) -> Optional[Callable[[list[dict[str, str]]], str]]:
    """Build an OpenAI-compatible HTTP upstream caller if LLM_SHIELD_UPSTREAM_URL is set."""
    if not config.upstream_url:
        return None

    url = config.upstream_url
    api_key = config.upstream_api_key
    model = config.upstream_model
    timeout_s = config.upstream_timeout_s

    def _call_upstream(messages: list[dict[str, str]]) -> str:
        payload = json.dumps({"model": model, "messages": messages}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        with urlopen_fn(req, timeout=timeout_s) as resp:  # type: ignore[attr-defined]
            body = json.loads(resp.read().decode("utf-8"))
        choices = body.get("choices") or []
        if not choices:
            return ""
        return str(choices[0].get("message", {}).get("content", ""))

    return _call_upstream
