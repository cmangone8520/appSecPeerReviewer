"""Unit tests for ReviewSettings validation and LLM factory configuration wiring."""

from __future__ import annotations

import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from app.llm.factory import build_llm_client
from app.llm.llm_settings import LLMSettings
from app.review.review_settings import ReviewSettings


def test_openai_model_defaults_to_gpt_6_luna(monkeypatch) -> None:
    monkeypatch.delenv("OPENAI_MODEL", raising=False)

    assert LLMSettings(_env_file=None).openai_model == "gpt-6-luna"


@pytest.mark.parametrize("bad_value", [0, -1, -100])
def test_review_settings_rejects_non_positive_max_diff_bytes(bad_value: int) -> None:
    with pytest.raises(ValidationError):
        ReviewSettings(MAX_DIFF_BYTES=bad_value)


@pytest.mark.parametrize("bad_value", [0, -1, -100])
def test_llm_settings_rejects_non_positive_anthropic_max_output_tokens(bad_value: int) -> None:
    with pytest.raises(ValidationError):
        LLMSettings(ANTHROPIC_MAX_OUTPUT_TOKENS=bad_value)


async def test_anthropic_client_uses_configured_max_output_tokens(monkeypatch) -> None:
    create = AsyncMock(
        return_value=SimpleNamespace(
            content=[SimpleNamespace(text='{"findings": []}')],
            model="claude-test",
            usage=SimpleNamespace(input_tokens=10, output_tokens=5),
        )
    )
    fake_anthropic = ModuleType("anthropic")
    fake_anthropic.AsyncAnthropic = lambda api_key: SimpleNamespace(  # type: ignore[attr-defined]
        messages=SimpleNamespace(create=create)
    )
    monkeypatch.setitem(sys.modules, "anthropic", fake_anthropic)

    client = build_llm_client(
        LLMSettings(
            LLM_PROVIDER="anthropic",
            ANTHROPIC_API_KEY="sk-ant-test",
            ANTHROPIC_MODEL="claude-test",
            ANTHROPIC_MAX_OUTPUT_TOKENS=1024,
        ),
        ReviewSettings(),
    )

    resp = await client.complete("system", "user")
    assert resp.content == '{"findings": []}'
    assert create.await_args.kwargs["max_tokens"] == 1024
