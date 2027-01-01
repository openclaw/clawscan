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


def test_tool_poisoning_pattern_preserves_ordered_detection():
    from mcp_scan.utils.pre_scan import _PATTERNS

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
        assert bool(candidate.search(content)) == bool(original.search(content)), content
