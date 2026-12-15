"""Book exactly one ledger entry per provider call on investigation stages."""

from unittest.mock import AsyncMock

import pytest
from app.core.cost_telemetry import CostTracker
from app.investigator import forensic_agent, recon_agent, report_writer_agent, responder_agent
from app.investigator.state import InvestigatorState
from app.llm import contract
from langchain_core.messages import AIMessage


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stage", "module", "entry", "content"),
    [
        ("recon", recon_agent, "_llm_recon", '{"summary":"Routine check."}'),
        ("forensic", forensic_agent, "_llm_forensic", '{"summary":"Routine check."}'),
        ("responder", responder_agent, "_llm_responder", '{"summary":"Routine check."}'),
        ("report_writer", report_writer_agent, "run_report_writer", "# Routine check\n\nNothing to report."),
    ],
)
@pytest.mark.parametrize("cached", [False, True])
async def test_investigation_call_accounting(monkeypatch, stage, module, entry, content, cached):
    reply = AIMessage(
        content=content,
        usage_metadata={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
        response_metadata={"headers": {"x-litellm-response-cost": "0.01", "x-litellm-model-name": "openai/gpt-4o-mini"}},
    )
    llm = AsyncMock()
    llm.model = "aisoc-test"
    llm.kwargs = {}
    llm.ainvoke.return_value = reply
    monkeypatch.setattr(module, "make_chat_model", lambda *args, **kwargs: llm)
    monkeypatch.setattr(module, "resolve_model_alias", lambda *_: "aisoc-test")
    monkeypatch.setattr(contract, "_RESPONSE_CACHE_ENABLED", True)
    monkeypatch.setattr(contract._RESPONSE_CACHE, "lookup", lambda **_: content if cached else None)
    monkeypatch.setattr(contract._RESPONSE_CACHE, "store", lambda **_: None)
    state = InvestigatorState(case_id="CASE-ACCOUNTING", tenant_id="test", alert_summary="Routine check")
    async with CostTracker(run_id="accounting-fixture", tenant_id="test", persist=False) as tracker:
        if stage == "report_writer":
            state = InvestigatorState.from_dict(await getattr(module, entry)(state.to_dict()))
        else:
            await getattr(module, entry)(state)

    # Report writer deliberately bypasses the text-only cache for finish-reason checks.
    expected = int(not cached or stage == "report_writer")
    assert llm.ainvoke.await_count == expected
    assert tracker.calls_made == expected
    assert tracker.tokens_used == 15 * expected
    response_rows = [row.metadata for row in state.audit_log if row.kind.value == "llm_response"]
    assert len(response_rows) == 1
    audit = response_rows[0]
    assert audit["tokens_used"] == 15 * expected
    if not expected:
        assert tracker.measured_cost_usd is None
        assert audit["cost_usd"] is None
        assert audit["resolved_model"] is None
    if expected:
        assert tracker.measured_cost_usd == pytest.approx(0.01)
        record = tracker._records[0]
        assert (record.step, record.tool, record.resolved_model) == (stage, f"llm.{stage}", "openai/gpt-4o-mini")
        assert audit["cost_usd"] == 0.01
        assert audit["cost_source"] == "gateway"
        assert audit["resolved_model"] == "openai/gpt-4o-mini"
        assert llm.ainvoke.await_args.kwargs == {}
