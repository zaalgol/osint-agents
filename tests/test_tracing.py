"""Optional Langfuse tracing: off/metadata-only by default, loopback-only, never breaks a call."""

from __future__ import annotations

import asyncio
import json
import sys
import types

import httpx
import pytest
from pydantic import BaseModel

from osint.core.config import LocalModels, LocalRole, TracingSettings
from osint.llm import tracing
from osint.llm.local import LLMError, LocalLLM, usage_tag
from osint.llm.tracing import LangfuseTracer, Tracer, build_tracer, is_loopback, problem


class FakeHandle:
    def __init__(self, kw: dict):
        self.start = kw
        self.updates: list[dict] = []
        self.ended = 0

    def update(self, **kw):
        self.updates.append(kw)

    def end(self):
        self.ended += 1


class FakeLangfuse:
    def __init__(self, fail: bool = False):
        self.handles: list[FakeHandle] = []
        self.fail = fail

    def create_trace_id(self, seed: str) -> str:
        return f"trace:{seed}"

    def start_observation(self, **kw):
        if self.fail:
            raise RuntimeError("langfuse is down")
        self.handles.append(FakeHandle(kw))
        return self.handles[-1]

    def flush(self):
        pass


class Answer(BaseModel):
    ok: bool


def _llm(handler) -> LocalLLM:
    cfg = LocalModels(base_url="http://llm.test/v1",
                      roles={"agent": LocalRole(model="m", context=4096, temperature=0)})
    return LocalLLM(cfg, slots=1, transport=httpx.MockTransport(handler))


def _ok(req: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"message": {"content": json.dumps({"ok": True})},
                                     "prompt_eval_count": 12, "eval_count": 3})


@pytest.fixture
def fake():
    client = FakeLangfuse()
    yield client
    tracing.set_tracer(Tracer())


def test_loopback_detection():
    assert is_loopback("http://127.0.0.1:3000") and is_loopback("http://localhost:3000")
    assert is_loopback("http://[::1]:3000")
    assert not is_loopback("https://cloud.langfuse.com")
    assert not is_loopback("http://10.0.0.5:3000")


def test_tracing_stays_off_unless_enabled_local_and_keyed(monkeypatch):
    # the optional SDK may not be installed; this test is about the config rules only
    monkeypatch.setitem(sys.modules, "langfuse", types.ModuleType("langfuse"))
    assert not build_tracer(TracingSettings()).enabled                      # default: off
    remote = TracingSettings(enabled=True, host="https://cloud.langfuse.com",
                             public_key="pk", secret_key="sk")
    assert "loopback" in problem(remote)
    assert not build_tracer(remote).enabled
    assert problem(remote.model_copy(update={"allow_remote": True})) is None
    unkeyed = TracingSettings(enabled=True)
    assert "keys" in problem(unkeyed)


def test_local_call_is_traced_without_content_by_default(fake):
    tracing.set_tracer(LangfuseTracer(fake, capture_content=False))
    llm = _llm(_ok)
    token = usage_tag.set(7)
    try:
        asyncio.run(llm.chat_json("agent", "secret system prompt", "extremist text", Answer))
    finally:
        usage_tag.reset(token)
    (h,) = fake.handles
    assert h.start["name"] == "local:agent" and h.start["model"] == "m"
    assert h.start["as_type"] == "generation"
    assert h.start["trace_context"] == {"trace_id": "trace:task-7"}   # grouped per task
    assert h.start["metadata"]["schema"] == "Answer" and h.start["metadata"]["task_id"] == 7
    assert "input" not in h.start                                      # metadata only
    assert h.updates == [{"usage_details": {"input": 12, "output": 3}}]
    assert h.ended == 1


def test_capture_content_sends_prompts_and_outputs(fake):
    tracing.set_tracer(LangfuseTracer(fake, capture_content=True))
    asyncio.run(_llm(_ok).chat_json("agent", "sys", "user text", Answer, images=[b"png"]))
    (h,) = fake.handles
    assert h.start["input"][1]["content"] == "user text"
    assert h.start["input"][1]["images"] == "<1 image(s)>"            # bytes never uploaded
    assert json.loads(h.updates[0]["output"]) == {"ok": True}


def test_backend_error_is_recorded_and_still_raised(fake):
    tracing.set_tracer(LangfuseTracer(fake))

    def boom(req):
        return httpx.Response(500, text="model crashed")

    with pytest.raises(LLMError):
        asyncio.run(_llm(boom).chat_json("agent", "s", "u", Answer))
    (h,) = fake.handles
    assert h.updates[0]["level"] == "ERROR" and "500" in h.updates[0]["status_message"]
    assert h.ended == 1


def test_a_broken_tracer_never_breaks_the_call():
    tracing.set_tracer(LangfuseTracer(FakeLangfuse(fail=True)))
    try:
        out = asyncio.run(_llm(_ok).chat_json("agent", "s", "u", Answer))
    finally:
        tracing.set_tracer(Tracer())
    assert out.ok is True


def test_observation_finishes_once():
    client = FakeLangfuse()
    obs = LangfuseTracer(client).generation("x", model="m")
    obs.finish(usage={"input": 1, "output": None})
    obs.finish(error="late")
    (h,) = client.handles
    assert h.ended == 1 and h.updates == [{"usage_details": {"input": 1}}]
