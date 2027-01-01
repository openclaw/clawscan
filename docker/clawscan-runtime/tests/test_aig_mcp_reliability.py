"""Request-budget and static-pattern regressions for the production MCP scanner."""

import random
import re

import httpx
import openai
import pytest


@pytest.fixture(autouse=True)
def isolated_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.mark.parametrize("budget, delay, succeeds", [(300, 90, True), (120, 90, True), (120, 150, False)])
def test_model_request_uses_the_response_budget(budget, delay, succeeds):
    from mcp_scan.utils.llm import LLM

    llm = LLM("stub", "stub-key", "https://model.invalid/v1", stream_timeout=budget)

    def respond(request):
        if delay > request.extensions["timeout"]["read"]:
            raise httpx.ReadTimeout("delayed first token", request=request)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=(
            'data: {"choices":[{"delta":{"content":"<empty>"}}]}\n\n'
            'data: [DONE]\n\n'
        ))

    llm.client._client.close()
    llm.client._client = httpx.Client(transport=httpx.MockTransport(respond), timeout=llm.client.timeout)
    llm.client.max_retries = 0
    try:
        if succeeds:
            assert llm.chat_stream([{"role": "user", "content": "audit"}])[0] == "<empty>"
        else:
            with pytest.raises(openai.APITimeoutError):
                llm.chat_stream([{"role": "user", "content": "audit"}])
    finally:
        llm.client.close()


@pytest.mark.parametrize("delay, succeeds", [(400, True), (650, False)])
def test_default_response_window_accepts_slow_first_token_but_stays_bounded(monkeypatch, delay, succeeds):
    from mcp_scan.utils import llm as module

    clock = [0.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: clock[0])
    llm = module.LLM("stub", "stub-key", "https://model.invalid/v1")

    def respond(request):
        clock[0] += delay
        if delay > request.extensions["timeout"]["read"]:
            raise httpx.ReadTimeout("delayed first token", request=request)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=(
            'data: {"choices":[{"delta":{"content":"<empty>"}}]}\n\n'
            'data: [DONE]\n\n'
        ))

    llm.client._client.close()
    llm.client._client = httpx.Client(transport=httpx.MockTransport(respond), timeout=llm.client.timeout)
    try:
        if succeeds:
            assert llm.chat_stream([{"role": "user", "content": "audit"}])[0] == "<empty>"
        else:
            with pytest.raises(openai.APITimeoutError):
                llm.chat_stream([{"role": "user", "content": "audit"}])
    finally:
        llm.client.close()


def test_tool_poisoning_pattern_preserves_ordered_detection():
    from mcp_scan.utils.pre_scan import _PATTERNS, _pattern_matches

    candidate = next(regex for name, regex, _ in _PATTERNS if name == "mcp_tool_poisoning")
    original = re.compile(r"tool.*?(name|description).*?(override|replace|hijack|inject|poison)", re.I | re.S)
    examples = [
        "tool\nNAME\nOVERRIDE", "override tool name", "name tool override", "tool override description poison",
        "tool description innocent tool name inject", "tool " * 50 + "name " * 50,
    ]
    rng = random.Random(81)
    words = ["tool", "name", "description", "override", "replace", "hijack", "inject", "poison", "unrelated", "\n"]
    examples += [" ".join(rng.choices(words, k=20)) for _ in range(500)]
    for content in examples:
        assert _pattern_matches(content, "mcp_tool_poisoning", candidate) == bool(original.search(content)), content


@pytest.mark.parametrize("finished_at, succeeds", [(299, True), (320, False)])
def test_terminal_stream_event_must_arrive_within_response_budget(monkeypatch, finished_at, succeeds):
    from mcp_scan.utils import llm as module

    clock = [0.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: clock[0])
    llm = module.LLM("stub", "stub-key", "https://model.invalid/v1", stream_timeout=300)

    class DelayedTerminalEvent(httpx.SyncByteStream):
        def __iter__(self):
            clock[0] = 50
            yield b'data: {"choices":[{"delta":{"content":"<empty>"}}]}\n\n'
            clock[0] = finished_at
            yield b'data: [DONE]\n\n'

    llm.client._client.close()
    llm.client._client = httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(
            200, headers={"content-type": "text/event-stream"}, stream=DelayedTerminalEvent(),
        )), timeout=llm.client.timeout,
    )
    llm.client.max_retries = 0
    try:
        if succeeds:
            assert llm.chat_stream([{"role": "user", "content": "audit"}])[0] == "<empty>"
        else:
            with pytest.raises(TimeoutError, match="300-second deadline"):
                llm.chat_stream([{"role": "user", "content": "audit"}])
    finally:
        llm.client.close()


@pytest.mark.parametrize("configured, expected", [(" medium ", "medium"), ("", None), (None, None)])
def test_model_request_preserves_configured_reasoning_effort(monkeypatch, configured, expected):
    import json
    from mcp_scan.utils.llm import LLM

    if configured is None:
        monkeypatch.delenv("REASONING_EFFORT", raising=False)
    else:
        monkeypatch.setenv("REASONING_EFFORT", configured)
    requests = []

    def respond(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=(
            'data: {"choices":[{"delta":{"content":"<empty>"}}]}\n\n'
            'data: [DONE]\n\n'
        ))

    llm = LLM("stub", "stub-key", "https://model.invalid/v1")
    llm.client._client.close()
    llm.client._client = httpx.Client(transport=httpx.MockTransport(respond))
    try:
        assert llm.chat_stream([{"role": "user", "content": "audit"}])[0] == "<empty>"
    finally:
        llm.client.close()
    assert len(requests) == 1
    if expected is None:
        assert "reasoning_effort" not in requests[0]
    else:
        assert requests[0]["reasoning_effort"] == expected


def test_transient_request_gets_a_fresh_response_deadline(monkeypatch):
    from mcp_scan.utils import llm as module

    clock = [0.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    requests = []

    def respond(request):
        requests.append(request)
        if len(requests) == 1:
            clock[0] += 300
            raise httpx.ReadTimeout("first request timed out", request=request)
        clock[0] += 1
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=(
            'data: {"choices":[{"delta":{"content":"<empty>"}}]}\n\n'
            'data: [DONE]\n\n'
        ))

    llm = module.LLM("stub", "stub-key", "https://model.invalid/v1", stream_timeout=300)
    llm.client._client.close()
    llm.client._client = httpx.Client(transport=httpx.MockTransport(respond), timeout=llm.client.timeout)
    try:
        assert llm.chat([{"role": "user", "content": "audit"}]) == "<empty>"
    finally:
        llm.client.close()
    assert len(requests) == 2, "a healthy retry must not be discarded by the prior request's deadline"


def test_exhausted_requests_have_one_retry_owner_and_fail_closed(monkeypatch):
    from mcp_scan.utils import llm as module

    clock = [0.0]
    requests = []
    monkeypatch.setattr(module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(module.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))

    def respond(request):
        requests.append(request)
        clock[0] += 300
        raise httpx.ReadTimeout("request timed out", request=request)

    llm = module.LLM("stub", "stub-key", "https://model.invalid/v1", stream_timeout=300)
    llm.client._client.close()
    llm.client._client = httpx.Client(transport=httpx.MockTransport(respond), timeout=llm.client.timeout)
    try:
        with pytest.raises(RuntimeError, match="LLM request retries exhausted") as error:
            llm.chat([{"role": "user", "content": "audit"}])
        assert isinstance(error.value.__cause__, openai.APITimeoutError)
    finally:
        llm.client.close()
    assert len(requests) == 5
    assert clock[0] == 1515
