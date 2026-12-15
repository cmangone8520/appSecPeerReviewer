import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app import main
from app.config import Settings
from app.diff import parse_diff
from app.github.github_settings import GitHubSettings
from app.llm.base import LLMResponse
from app.llm.factory import build_llm_client
from app.llm.llm_settings import LLMSettings
from app.review.base import ReviewContext
from app.review.review_settings import ReviewSettings
from app.review.reviewers.llm import LLMReviewer


@pytest.mark.parametrize("environment, strict", [("production", False), ("development", True)])
@pytest.mark.parametrize(
    "provider, required_key", [("openai", "OPENAI_API_KEY"), ("anthropic", "ANTHROPIC_API_KEY")]
)
def test_given_strict_startup_when_active_provider_key_is_missing_then_startup_fails(
    monkeypatch, environment, strict, provider, required_key
):
    # Given GitHub settings but no key for the selected provider.
    def settings():
        return Settings(
            APP_ENV=environment,
            STRICT_STARTUP_VALIDATION=strict,
            github=GitHubSettings(
                GITHUB_APP_ID="7",
                GITHUB_APP_PRIVATE_KEY="synthetic-key",
                GITHUB_WEBHOOK_SECRET="synthetic-secret",
            ),
            llm=LLMSettings(LLM_PROVIDER=provider, OPENAI_API_KEY="", ANTHROPIC_API_KEY=""),
        )

    monkeypatch.setattr(main, "get_settings", settings)

    # When FastAPI starts, then validation identifies the active provider's missing key.
    with pytest.raises(
        ValidationError, match=f"Missing required environment variables: {required_key}"
    ):
        with TestClient(main.app):
            pytest.fail("Startup should have failed before accepting requests")


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
@pytest.mark.parametrize("has_usage", [True, False])
async def test_given_sdk_response_when_completing_then_provider_normalizes_it(
    monkeypatch, provider, has_usage
):
    # Given the selected provider's SDK response shape.
    content = '  {"findings": []}  '
    if provider == "openai":
        usage = SimpleNamespace(prompt_tokens=11, completion_tokens=7) if has_usage else None
        response = SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=content))],
            usage=usage,
            model="echoed-model",
        )
        create = AsyncMock(return_value=response)
        constructor = Mock(
            return_value=SimpleNamespace(
                chat=SimpleNamespace(completions=SimpleNamespace(create=create))
            )
        )
        monkeypatch.setattr("app.llm.openai_client.AsyncOpenAI", constructor)
    else:
        usage = SimpleNamespace(input_tokens=11, output_tokens=7) if has_usage else None
        response = SimpleNamespace(
            content=[SimpleNamespace(type="non-text"), SimpleNamespace(text=content)],
            usage=usage,
            model="echoed-model",
        )
        create = AsyncMock(return_value=response)
        constructor = Mock(return_value=SimpleNamespace(messages=SimpleNamespace(create=create)))
        monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(AsyncAnthropic=constructor))

    settings = LLMSettings(
        LLM_PROVIDER=provider,
        OPENAI_API_KEY="synthetic-openai",
        OPENAI_MODEL="configured-model",
        OPENAI_MAX_OUTPUT_TOKENS=2048,
        ANTHROPIC_API_KEY="synthetic-anthropic",
        ANTHROPIC_MODEL="configured-model",
    )

    # When the factory-created adapter completes a request.
    adapter = build_llm_client(settings, ReviewSettings())
    result = await adapter.complete("system text", "user text")

    # Then it sends the provider-specific request and returns the shared response type.
    assert adapter.provider == provider
    assert adapter.model == "configured-model"
    input_tokens, output_tokens = (11, 7) if has_usage else (0, 0)
    assert result == LLMResponse(content.strip(), "echoed-model", input_tokens, output_tokens)
    create.assert_awaited_once()
    request = create.await_args.kwargs
    assert request["model"] == "configured-model"
    assert request["messages"][-1] == {"role": "user", "content": "user text"}
    if provider == "openai":
        constructor.assert_called_once_with(
            api_key="synthetic-openai", timeout=settings.openai_http_timeout
        )
        assert request["messages"][0] == {"role": "system", "content": "system text"}
        assert request["response_format"] == {"type": "json_object"}
        assert request["max_completion_tokens"] == 2048
        assert "max_tokens" not in request
    else:
        constructor.assert_called_once_with(api_key="synthetic-anthropic")
        assert request["system"] == "system text"


def test_given_anthropic_without_sdk_when_building_client_then_error_explains_dependency(
    monkeypatch,
):
    monkeypatch.setitem(sys.modules, "anthropic", None)
    settings = LLMSettings(LLM_PROVIDER="anthropic", ANTHROPIC_API_KEY="synthetic")

    with pytest.raises(ImportError, match="anthropic.*package is required"):
        build_llm_client(settings, ReviewSettings())


def test_given_unknown_provider_when_building_client_then_configuration_is_rejected():
    settings = LLMSettings(LLM_PROVIDER="unknown")

    with pytest.raises(ValueError, match="unknown"):
        build_llm_client(settings, ReviewSettings())


@pytest.mark.parametrize("prompt_state", ["present", "missing", "unreadable"])
async def test_given_prompt_file_state_when_reviewing_then_uses_file_or_fallback(
    tmp_path, prompt_state
):
    # Given a readable, missing, or unreadable prompt path.
    prompt_path = tmp_path / "prompt"
    if prompt_state == "present":
        prompt_path.write_text("  custom prompt  ", encoding="utf-8")
    elif prompt_state == "unreadable":
        prompt_path.mkdir()

    settings = Settings(
        llm=LLMSettings(OPENAI_API_KEY="synthetic", LLM_FALLBACK_PROMPT="fallback prompt"),
        review=ReviewSettings(PROMPT_FILE=str(prompt_path)),
    )
    provider = SimpleNamespace(
        provider="openai",
        model="test-model",
        complete=AsyncMock(return_value=LLMResponse('{"findings": []}', "test-model")),
    )
    diff = "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -0,0 +1 @@\n+line\n"

    # When the reviewer runs, then the correct system prompt reaches the provider.
    context = ReviewContext(diff, parse_diff(diff), settings)
    assert await LLMReviewer(settings, client=provider).review(context) == []
    provider.complete.assert_awaited_once()
    expected = "custom prompt" if prompt_state == "present" else "fallback prompt"
    assert provider.complete.await_args.args[0] == expected
