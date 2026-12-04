"""OllamaClient speaks the /api/chat protocol: JSON format, no streaming, parses the reply."""
import json
import socket
import threading
import time

import pytest
import uvicorn
from fastapi import FastAPI, Request

from app.core.config import get_settings
from app.pipeline.llm.client import LlmError, OllamaClient

seen: list[dict] = []
fake = FastAPI()


@fake.post("/api/chat")
async def chat(req: Request):
    body = await req.json()
    seen.append(body)
    if body["model"] == "broken":
        return {"message": {"role": "assistant", "content": "not json at all"}}
    return {"model": body["model"], "message": {"role": "assistant", "content": json.dumps({"summary": "ok"})},
            "done": True, "prompt_eval_count": 12, "eval_count": 3}


@pytest.fixture(scope="module")
def ollama_url():
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
    server = uvicorn.Server(uvicorn.Config(fake, host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=server.run, daemon=True); th.start()
    while not server.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True


async def test_chat_json(ollama_url, monkeypatch):
    monkeypatch.setattr(get_settings(), "ollama_base_url", ollama_url)
    reply = await OllamaClient("llama3.2:3b").chat_json("sys", "user")
    assert reply.content == {"summary": "ok"} and reply.prompt_tokens == 12
    body = seen[-1]
    assert body["format"] == "json" and body["stream"] is False
    assert [m["role"] for m in body["messages"]] == ["system", "user"]


async def test_unreachable_server_raises(monkeypatch):
    monkeypatch.setattr(get_settings(), "ollama_base_url", "http://127.0.0.1:9")
    with pytest.raises(LlmError):
        await OllamaClient().chat_json("s", "u")


async def test_non_json_reply(ollama_url, monkeypatch):
    monkeypatch.setattr(get_settings(), "ollama_base_url", ollama_url)
    try:
        r = await OllamaClient("broken").chat_json("s", "u")
        assert isinstance(r.content, dict)
    except LlmError:
        pass
