"""Tiny Ollama client (open-source local LLM). Supports tool calling and JSON mode."""
from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Optional

import httpx

from app.config import settings

log = logging.getLogger("llm")
_status = {"ok": None, "checked": 0.0, "models": []}


def available(force: bool = False) -> bool:
    if not force and time.time() - _status["checked"] < 30 and _status["ok"] is not None:
        return _status["ok"]
    try:
        r = httpx.get(f"{settings.ollama_url}/api/tags", timeout=3)
        models = [m["name"] for m in r.json().get("models", [])]
        _status.update(ok=any(m.split(":")[0] == settings.llm_model.split(":")[0] for m in models) or
                       settings.llm_model in models, models=models)
    except Exception:
        _status.update(ok=False, models=[])
    _status["checked"] = time.time()
    return _status["ok"]


def status() -> dict:
    available()
    return {"available": bool(_status["ok"]), "model": settings.llm_model, "installed": _status["models"],
            "url": settings.ollama_url}


def chat(messages: list[dict], tools: Optional[list[dict]] = None, json_mode: bool = False,
         temperature: float = 0.1) -> dict:
    body: dict[str, Any] = {"model": settings.llm_model, "messages": messages, "stream": False,
                            "think": settings.llm_think,
                            "options": {"temperature": temperature, "seed": 7,
                                        "num_ctx": settings.llm_num_ctx}}
    if tools:
        body["tools"] = tools
    if json_mode:
        body["format"] = "json"
    r = httpx.post(f"{settings.ollama_url}/api/chat", json=body, timeout=settings.llm_timeout)
    r.raise_for_status()
    msg = r.json().get("message", {})
    if msg.get("content"):
        msg["content"] = re.sub(r"<think>.*?</think>", "", msg["content"], flags=re.S).strip()
    return msg


def chat_json(messages: list[dict]) -> dict:
    msg = chat(messages, json_mode=True)
    txt = msg.get("content") or "{}"
    try:
        return json.loads(txt)
    except json.JSONDecodeError:
        start, end = txt.find("{"), txt.rfind("}")
        return json.loads(txt[start:end + 1]) if start >= 0 else {}
