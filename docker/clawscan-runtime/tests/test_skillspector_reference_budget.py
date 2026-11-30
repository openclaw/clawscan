"""A scanner budget gap is not itself evidence against a referenced file (NVIDIA #983)."""

import pytest
from skillspector.inspection_ledger import LedgerOutcome, LedgerReason, ledger_event
from skillspector.nodes.finalize_inspection_ledger import finalize_inspection_ledger


@pytest.mark.parametrize(
    "extra_reason,disposition,expect_high",
    [(None, "analyzed", False), (LedgerReason.STATIC_PARSE_LIMIT, "analyzed", True),
     (None, "failed", True)],
)
def test_budget_gaps_remain_partial_without_hiding_artifact_evidence(
    extra_reason, disposition, expect_high
):
    path = "references/notes.md"
    events = [ledger_event(outcome=LedgerOutcome.PARTIAL, phase="semantic",
                           analyzer_id="mcp_tool_poisoning", path=path,
                           reason=LedgerReason.OUTPUT_LIMIT,
                           observed_records=257, limit_records=256)]
    if extra_reason is not None:
        events.append(ledger_event(outcome=LedgerOutcome.PARTIAL, phase="static",
                                   analyzer_id="static_patterns_tool_misuse", path=path,
                                   reason=extra_reason))
    result = finalize_inspection_ledger({
        "components": ["SKILL.md", path], "findings": [], "effective_finding_ids": [],
        "artifact_inventory": [{"path": path, "disposition": disposition, "content_kind": "text"}],
        "artifact_references": [{"source_path": "SKILL.md", "line": 1, "column": 1,
                                 "evidence": f"[Notes]({path})", "target_path": path,
                                 "status": "resolved", "disposition": "analyzed"}],
        "inspection_ledger": events, "analyzer_status_events": [],
    })
    completeness = result["analysis_completeness"]
    assert completeness["status"] == ("failed" if disposition == "failed" else "partial")
    assert not completeness["is_complete"]
    reasons = {e["reason_code"] for e in completeness["ledger_exceptions"] if e.get("path") == path}
    assert LedgerReason.OUTPUT_LIMIT in reasons
    if extra_reason is not None:
        assert extra_reason in reasons
    assert [(f.rule_id, f.severity, f.matched_text) for f in result["findings"]] == (
        [("AE1", "HIGH", path)] if expect_high else []
    )
