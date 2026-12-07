"""LLM clients. Local Ollama now; a hosted model (API key) can be added as another client later.

Every call is preceded by a privacy check on the outgoing prompt (see guard.check_prompt): a prompt that still
contains personal data is refused before it leaves the process.
"""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from app.core.config import get_settings

log = logging.getLogger(__name__)


@dataclass
class LlmReply:
    content: dict[str, Any]
    raw: str
    model: str
    latency_ms: float
    prompt_tokens: int = 0
    completion_tokens: int = 0


class LlmError(RuntimeError):
    pass


class OllamaClient:
    def __init__(self, model: str | None = None) -> None:
        s = get_settings()
        self.base = s.ollama_base_url.rstrip("/")
        self.model = model or s.ollama_model
        self.timeout = s.llm_timeout_seconds
        self.temperature = s.llm_temperature

    async def chat_json(self, system: str, user: str) -> LlmReply:
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "format": "json",
            "stream": False,
            "options": {
                "temperature": self.temperature,
                "num_gpu": 0,
                "num_ctx": 4096,
                "num_predict": 1024,
            },
        }
        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(f"{self.base}/api/chat", json=payload)
                resp.raise_for_status()
                body = resp.json()
        except httpx.HTTPError as exc:
            raise LlmError(f"Ollama call failed: {exc}") from exc
        raw = (body.get("message") or {}).get("content", "")
        return LlmReply(_parse_json(raw), raw, self.model, round((time.perf_counter() - t0) * 1000, 1),
                        body.get("prompt_eval_count", 0), body.get("eval_count", 0))



class AnthropicClient:
    """Claude API provider; external transmission disabled by default."""

    def __init__(self, model: str | None = None) -> None:
        s = get_settings()
        self.key = s.anthropic_api_key
        self.model = s.anthropic_model
        self.timeout = min(s.llm_timeout_seconds, 120)
        self.max_tokens = s.anthropic_max_tokens

        if not s.anthropic_external_enabled:
            raise LlmError("External LLM transmission is disabled")

        if not self.key or not self.model:
            raise LlmError("Anthropic configuration incomplete")

    async def chat_json(self, system: str, user: str) -> LlmReply:
        import asyncio
        import random
        from app.pipeline.llm import guard

        # Additional provider-boundary validation.
        guard.check_prompt(system + "\n" + user, [])

        # Initial integration permits only a fixed synthetic test.
        if system != "Return only a valid JSON object." or user != 'Return {"status":"MICROLENZ_AI_READY"}':
            raise LlmError("Live external prompts are blocked pending privacy approval")

        payload = {
            "model": self.model,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "max_tokens": self.max_tokens,
        }

        headers = {
            "x-api-key": self.key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }

        t0 = time.perf_counter()

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            for attempt in range(3):
                try:
                    response = await client.post(
                        "https://api.anthropic.com/v1/messages",
                        headers=headers,
                        json=payload,
                    )
                except httpx.TransportError as exc:
                    if attempt == 2:
                        raise LlmError("Anthropic transport failure") from exc
                    await asyncio.sleep(2 ** attempt + random.random())
                    continue

                if response.status_code == 429 or response.status_code >= 500:
                    if attempt == 2:
                        raise LlmError(f"Anthropic temporary failure: HTTP {response.status_code}")
                    try:
                        delay = float(response.headers.get("retry-after", "0"))
                    except ValueError:
                        delay = 0
                    await asyncio.sleep(max(delay, 2 ** attempt + random.random()))
                    continue

                if not response.is_success:
                    raise LlmError(f"Anthropic API error: HTTP {response.status_code}")

                body = response.json()

                if body.get("stop_reason") != "end_turn":
                    raise LlmError("Incomplete Anthropic response")

                raw = "".join(
                    b.get("text", "")
                    for b in body.get("content", [])
                    if b.get("type") == "text"
                )

                content = _parse_json(raw)

                if not isinstance(content, dict):
                    raise LlmError("Expected JSON object")

                usage = body.get("usage", {})

                return LlmReply(
                    content=content,
                    raw=raw,
                    model=body.get("model", self.model),
                    latency_ms=round((time.perf_counter()-t0)*1000, 1),
                    prompt_tokens=usage.get("input_tokens", 0),
                    completion_tokens=usage.get("output_tokens", 0),
                )

        raise LlmError("Anthropic retry limit reached")


class MockClient:
    """Deterministic stand-in for tests and demos without Ollama. Builds the answer from the prompt's facts."""

    def __init__(self, model: str | None = None) -> None:
        self.model = "mock"

    async def chat_json(self, system: str, user: str) -> LlmReply:
        facts = _parse_json(user.split("FACTS_JSON:", 1)[-1]) if "FACTS_JSON:" in user else {}
        if facts.get("task") == "overview":
            c = facts["counts"]
            content = {"lines": [
                f"{c['true_positives']} security incident{'s' if c['true_positives'] != 1 else ''} validated as True Positive.",
                f"{c['false_positives']} incident{'s' if c['false_positives'] != 1 else ''} closed as False Positive." if c["false_positives"] else "No False Positives recorded.",
                f"{c['new_incidents']} new incident type{'s' if c['new_incidents'] != 1 else ''} detected with no history." if c["new_incidents"] else "No new incident types detected.",
                f"{c['pending']} security incident{'s' if c['pending'] != 1 else ''} pending further assessment.",
            ]}
        else:
            inc = facts.get("incident", {})
            ml = facts.get("model", {})
            # Demo stand-in only: one finding per sentence of the (masked) description; steps from the matched playbook.
            ev = inc.get("evidence") or [x.strip() for x in re.split(r"(?<=[.!?])\s+", inc.get("description", "")) if x.strip()]
            pb = ((facts.get("history") or {}).get("playbook") or {})
            content = {
                "summary": f"{inc.get('title')}: {inc.get('description', '')[:240]}",
                "severity_assessment": f"Severity {inc.get('severity')} with model verdict {ml.get('verdict')} at confidence {ml.get('confidence')}.",
                "business_impact": "Possible, not confirmed: impact depends on whether the activity succeeded.",
                "verdict_explanation": ml.get("reasoning", ""),
                "supporting_evidence": ev[:4],
                "weakening_evidence": ["Enrichment data (reputation, sandbox) is not available."],
                "alternative_explanation": "A benign administrative or user action has not been ruled out.",
                "what_would_change": "Confirmation from the affected user or enrichment results.",
                "key_findings": [{"finding": e, "strength": "Confirmed", "source": inc.get("product", ""), "conclusion": "Recorded in the incident."} for e in ev[:4]],
                "factors": {k: "No evidence in the available data." for k in (
                    "lateral_movement", "privilege_escalation", "data_exfiltration")} | {
                    "why_suspicious": inc.get("description", ""), "attack_technique": inc.get("mitre") or "Not determined",
                    "alternative_explanation": "Not ruled out.", "account_or_asset_compromise": "Possible, not confirmed.",
                    "control_effectiveness": "Unknown."},
                "recommended_steps": list(pb.get("steps") or [])[:6] or [
                    "Verify the activity with the affected user", "Review related authentication events",
                    "Contain the affected account or host if confirmed"],
                "sir": {"synopsis": f"{inc.get('title')} under investigation.", "sections": [], "recommendations": []},
            }
        return LlmReply(content, json.dumps(content), "mock", 1.0)


def _parse_json(raw: str) -> dict[str, Any]:
    raw = raw.strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        m = re.search(r"\{[\s\S]*\}", raw)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                pass
    raise LlmError("LLM did not return valid JSON")


def get_client(model: str | None = None):
    s = get_settings()
    if s.llm_provider == "anthropic":
        return AnthropicClient(model)
    return MockClient(model) if s.llm_provider == "mock" else OllamaClient(model)
