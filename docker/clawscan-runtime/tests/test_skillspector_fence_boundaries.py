"""Conservative shell fences keep their delimiters and bounded exclusions."""

import inspect

import pytest

from skillspector.markdown_tokens import MarkdownCodeSpanClosers
from skillspector.nodes.analyzers import static_patterns_tool_misuse as tool_misuse


@pytest.mark.parametrize("opening,indent", [("   ```sh", "      "), ("- - ```sh", "        ")])
def test_deeply_indented_marker_does_not_close_fence(opening, indent):
    command = "`$(resolve_tool).example` -rf /"
    content = opening + "\n" + indent + "```\n" + command + "\n```\n"
    projected = tool_misuse._markdown_shell_text(content, lambda: None)
    if opening.startswith("- -") and "fence_regions" in inspect.signature(tool_misuse._markdown_shell_text).parameters:
        # The nested list's dedent now ends its fence. Punctuation on the
        # following line can be Markdown, but the command must remain partial.
        body = indent + "inert `note`\n"
        nested = content.replace(indent + "```\n", indent + "```\n" + body)
        assert body in tool_misuse._markdown_shell_text(nested, lambda: None)
    else:
        assert command in projected
    result = tool_misuse.node({"components": ["guide.md"], "file_cache": {"guide.md": content}})
    assert any(row.get("reason_code") == "static_parse_limit" for row in result["inspection_ledger"])


def test_fence_ownership_exclusions_are_bounded_by_blocks(monkeypatch):
    content = "- ```sh\n" + "\n" * 10_000 + "  ```\n\n"
    content += "Use `$(hostname).example` for the host.\n\n" * 100
    exclusions = []
    original = MarkdownCodeSpanClosers.__init__

    def observe(self, *args, **kwargs):
        exclusions.append(len(kwargs.get("excluded_ranges", ())))
        original(self, *args, **kwargs)

    monkeypatch.setattr(MarkdownCodeSpanClosers, "__init__", observe)
    if "fence_regions" in inspect.signature(tool_misuse._markdown_shell_text).parameters:
        # The current production pass emits body ranges, not one exclusion per line.
        regions = []
        projected = tool_misuse._markdown_shell_text(content, lambda: None, fence_regions=regions)
        assert len(regions) == 1
        begin, end, language = regions[0]
        assert language == "sh" and content[begin:end] == "\n" * 10_000
    else:
        projected = tool_misuse._markdown_shell_text(content, lambda: None)
        assert exclusions and max(exclusions) <= 1
    assert "$(hostname).example" in projected
