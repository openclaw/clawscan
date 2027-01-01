"""Real-SDK Responses wire contracts for the isolated MCP scanner client."""

import asyncio
import copy
import json
import threading

import httpx
import openai
import pytest

from test_aig_responses import (
    AsyncWire, HISTORY, TEXT, USAGE, WireStream, completed, event, happy_events, result,
)

MODEL = result()["model"]


@pytest.fixture
def mcp_client(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    from mcp_scan.utils import llm as module
    monkeypatch.delenv("AIG_SERVICE_TIER", raising=False)
    monkeypatch.setenv("REASONING_EFFORT", "medium")
    real_sync, real_async = openai.OpenAI, openai.AsyncOpenAI
    clients = []

    def factory(responses, budget=600, model=MODEL, base_url="https://api.openai.com/custom/v1", first_byte_delay=None):
        requests, wires = [], []

        def respond(request):
            requests.append(request)
            if first_byte_delay is not None and first_byte_delay > request.extensions["timeout"]["read"]:
                raise httpx.ReadTimeout("delayed first byte", request=request)
            value = responses[min(len(requests) - 1, len(responses) - 1)]
            if isinstance(value, tuple):
                status, body = value
                return httpx.Response(status, json=body)
            if isinstance(value, httpx.AsyncByteStream):
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=value)
            wire = WireStream(value)
            wires.append(wire)
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=wire)

        async def respond_async(request):
            response = respond(request)
            if isinstance(response.stream, httpx.SyncByteStream):
                response.stream = AsyncWire(response.stream)
            return response

        def sync_client(**kwargs):
            client = real_sync(http_client=httpx.Client(transport=httpx.MockTransport(respond)), **kwargs)
            clients.append(client)
            return client

        def async_client(**kwargs):
            return real_async(http_client=httpx.AsyncClient(transport=httpx.MockTransport(respond_async)), **kwargs)

        monkeypatch.setattr(openai, "OpenAI", sync_client)
        monkeypatch.setattr(openai, "AsyncOpenAI", async_client)
        client = module.LLM(model, "fixture-not-a-key", base_url, stream_timeout=budget)
        if hasattr(client, "_responses_retry_delay"):
            monkeypatch.setattr(client, "_responses_retry_delay", lambda *_: 0)
        return client, requests, wires

    yield factory
    for client in clients:
        client.close()


def test_mcp_uses_responses_complete_history_usage_and_standard_tier(mcp_client):
    client, requests, wires = mcp_client([happy_events()])
    history = copy.deepcopy(HISTORY)
    assert client.chat(history, ret_usage=True) == (TEXT, USAGE)
    assert history == HISTORY
    assert len(requests) == 1
    assert requests[0].url.path == "/custom/v1/responses"
    assert json.loads(requests[0].content) == {
        "model": MODEL, "input": HISTORY, "stream": True, "store": False,
        "service_tier": "default", "reasoning": {"effort": "medium"},
    }
    assert all(w.closed.is_set() for w in wires)


@pytest.mark.parametrize("events", [
    [],
    [event("response.output_text.delta", delta="partial")],
    [event("response.incomplete", response=result(status="incomplete"))],
    [event("response.refusal.delta", delta="refused")],
    [completed(text=" ")],
    [event("response.failed", response=result(status="failed", error={"code": "invalid_prompt", "message": "invalid"}))],
])
def test_mcp_unusable_responses_fail_once_without_outer_retries(mcp_client, events):
    from mcp_scan.utils.llm import LLMRequestError

    client, requests, wires = mcp_client([events])
    with pytest.raises(LLMRequestError):
        client.chat(HISTORY)
    assert len(requests) == 1
    assert all(w.closed.is_set() for w in wires)


def test_mcp_transient_responses_have_one_retry_owner(mcp_client):
    overload = (503, {"error": {"code": "server_is_overloaded", "type": "service_unavailable_error", "message": "busy"}})
    client, requests, _ = mcp_client([overload, overload, happy_events()])
    assert client.chat(HISTORY) == TEXT
    assert len(requests) == 3


def test_mcp_exhausted_responses_do_not_multiply_retry_budgets(mcp_client):
    from mcp_scan.utils.llm import LLMRequestError

    overload = (503, {"error": {"code": "server_is_overloaded", "type": "service_unavailable_error", "message": "busy"}})
    client, requests, _ = mcp_client([overload])
    with pytest.raises(LLMRequestError):
        client.chat(HISTORY)
    assert len(requests) == 3


def test_mcp_responses_runs_inside_the_real_agent_event_loop(mcp_client):
    client, requests, _ = mcp_client([happy_events()])

    async def run():
        return client.chat(HISTORY)

    assert asyncio.run(run()) == TEXT
    assert len(requests) == 1
    assert not any(t.name == "aig-responses" for t in threading.enumerate())


def test_mcp_other_models_keep_the_existing_chat_contract(mcp_client):
    chunks = [{"choices": [{"delta": {"content": TEXT}}]}]
    client, requests, _ = mcp_client([chunks], model="custom-provider-model")
    assert client.chat(HISTORY) == TEXT
    payload = json.loads(requests[0].content)
    assert requests[0].url.path.endswith("/chat/completions")
    assert payload["messages"] == HISTORY
    assert payload["reasoning_effort"] == "medium"
    assert "service_tier" not in payload


def test_mcp_stalled_responses_respect_deadline_and_close(mcp_client):
    from mcp_scan.utils.llm import LLMRequestError

    class Stalled(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            yield b'data: {"type":"response.created","response":{"id":"fixture"}}\n\n'
            await asyncio.sleep(10)

        async def aclose(self):
            self.closed = True

    stream = Stalled()
    client, requests, _ = mcp_client([stream], budget=0.03)
    with pytest.raises(LLMRequestError):
        client.chat(HISTORY)
    assert len(requests) == 1
    assert stream.closed
    assert not any(t.name == "aig-responses" for t in threading.enumerate())


@pytest.mark.parametrize("tier", ["default", "auto", "flex", "priority"])
def test_mcp_responses_preserve_existing_service_tier_override(mcp_client, monkeypatch, tier):
    monkeypatch.setenv("AIG_SERVICE_TIER", tier)
    client, requests, _ = mcp_client([happy_events()])
    assert client.chat(HISTORY) == TEXT
    assert json.loads(requests[0].content)["service_tier"] == tier


def test_mcp_responses_preserve_the_full_slow_first_byte_budget(mcp_client):
    client, requests, _ = mcp_client([happy_events()], first_byte_delay=90)
    assert client.chat(HISTORY) == TEXT
    assert len(requests) == 1
    assert 590 <= requests[0].extensions["timeout"]["read"] <= 600


def test_mcp_same_model_custom_gateway_keeps_chat_completions(mcp_client):
    chunks = [{"choices": [{"delta": {"content": TEXT}}]}]
    client, requests, _ = mcp_client([chunks], base_url="https://gateway.invalid/v1")
    assert client.chat(HISTORY) == TEXT
    assert len(requests) == 1
    assert requests[0].url.path == "/v1/chat/completions"
    payload = json.loads(requests[0].content)
    assert payload["model"] == MODEL
    assert "service_tier" not in payload


@pytest.mark.parametrize("status,category", [(401,"credentials_rejected"),(403,"permission_denied"),(400,"request_rejected"),(404,"request_rejected"),(429,"rate_limited")])
def test_mcp_provider_failures_have_safe_actionable_categories(mcp_client, status, category):
    from mcp_scan.utils.llm import LLMRequestError

    client, requests, _ = mcp_client([(status,{"error":{"message":"private-provider-body","type":"api_error"}})])
    with pytest.raises(LLMRequestError) as error:
        client.chat(HISTORY)
    assert len(requests) == 1
    assert category in str(error.value.__cause__)
    assert "private-provider-body" not in str(error.value.__cause__)


def test_mcp_expired_read_has_safe_timeout_category_without_outer_retries(mcp_client):
    from mcp_scan.utils.llm import LLMRequestError

    client, requests, _ = mcp_client([happy_events()], first_byte_delay=650)
    with pytest.raises(LLMRequestError) as error:
        client.chat(HISTORY)
    assert len(requests) == 1
    assert "(timeout)" in str(error.value.__cause__)
