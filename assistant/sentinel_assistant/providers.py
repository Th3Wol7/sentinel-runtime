"""LLM providers: Anthropic (Claude), OpenAI, Google (Gemini), OpenRouter, and
any local OpenAI-compatible server (Ollama, llama.cpp, vLLM). stdlib only.

Config is a dict: {provider, api_key, model, base_url?}. `build_request` is pure
(testable); `complete` performs the HTTP call.
"""
from __future__ import annotations

import json
import os
import urllib.request

DEFAULT_MODELS = {
    "anthropic": "claude-opus-4-8",
    "openai": "gpt-4o",
    "google": "gemini-1.5-pro",
    "openrouter": "anthropic/claude-3.5-sonnet",
    "local": "llama3",
}
_OPENAI_BASE = {
    "openai": "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "local": "http://localhost:11434/v1",
}


def config_from_env() -> dict:
    provider = os.environ.get("SENTINEL_AI_PROVIDER", "anthropic")
    return {
        "provider": provider,
        "api_key": os.environ.get("SENTINEL_AI_API_KEY"),
        "model": os.environ.get("SENTINEL_AI_MODEL", DEFAULT_MODELS.get(provider, "")),
        "base_url": os.environ.get("SENTINEL_AI_BASE_URL"),
    }


def build_request(cfg: dict, system: str, user: str):
    """Return (url, headers, body, parse) for the configured provider."""
    provider = cfg["provider"]
    model = cfg.get("model") or DEFAULT_MODELS.get(provider, "")
    key = cfg.get("api_key") or ""

    if provider in _OPENAI_BASE or provider == "openai":
        base = cfg.get("base_url") or _OPENAI_BASE[provider]
        url = base.rstrip("/") + "/chat/completions"
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        body = {
            "model": model,
            "temperature": 0,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        return url, headers, body, lambda r: r["choices"][0]["message"]["content"]

    if provider == "anthropic":
        url = (cfg.get("base_url") or "https://api.anthropic.com") + "/v1/messages"
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
        body = {"model": model, "max_tokens": 1024, "system": system, "messages": [{"role": "user", "content": user}]}
        return url, headers, body, lambda r: r["content"][0]["text"]

    if provider == "google":
        base = cfg.get("base_url") or "https://generativelanguage.googleapis.com"
        url = f"{base}/v1beta/models/{model}:generateContent?key={key}"
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"temperature": 0},
        }
        return url, {}, body, lambda r: r["candidates"][0]["content"]["parts"][0]["text"]

    raise ValueError(f"unknown provider: {provider}")


def complete(cfg: dict, system: str, user: str, timeout: float = 60) -> str:
    url, headers, body, parse = build_request(cfg, system, user)
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (operator-configured)
        return parse(json.load(resp))
