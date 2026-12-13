from unittest.mock import AsyncMock

import httpx
import pytest

from app.config import Settings
from app.github.github_settings import GitHubSettings
from app.review.review_settings import ReviewSettings
from app.review.tasks import _run_review


@pytest.mark.parametrize("oversized", [False, True])
async def test_review_reuses_and_closes_github_client(monkeypatch, oversized):
    settings = Settings(
        github=GitHubSettings(
            GITHUB_API_BASE="https://api.example.test",
            GITHUB_AUTH_HTTP_TIMEOUT=2,
            GITHUB_HTTP_TIMEOUT=7,
        ),
        review=ReviewSettings(MAX_DIFF_BYTES=1 if oversized else 100),
    )
    diff = "sample diff"
    responses = {
        ("POST", "/app/installations/1/access_tokens"): httpx.Response(
            201, json={"token": "install-token"}
        ),
        ("GET", "/repos/owner/repo/pulls/42"): httpx.Response(200, text=diff),
        ("POST", "/repos/owner/repo/pulls/42/reviews"): httpx.Response(200, json={"id": 1}),
    }
    calls = []

    def handle(request):
        key = (request.method, request.url.path)
        calls.append(key)
        is_auth = key[1].endswith("/access_tokens")
        expected_timeout = 2 if is_auth else 7
        assert request.extensions["timeout"] == dict.fromkeys(
            ("connect", "read", "write", "pool"), expected_timeout
        )
        assert request.headers["Authorization"] == (
            "Bearer app-jwt" if is_auth else "Bearer install-token"
        )
        return responses[key]

    real_client = httpx.AsyncClient
    clients = []

    def make_client(**kwargs):
        client = real_client(transport=httpx.MockTransport(handle), **kwargs)
        clients.append(client)
        return client

    monkeypatch.setattr(httpx, "AsyncClient", make_client)
    monkeypatch.setattr("app.github.auth._mint_app_jwt", lambda _: "app-jwt")
    pipeline = AsyncMock()
    pipeline.run.return_value = []

    await _run_review(
        pipeline=pipeline,
        settings=settings,
        installation_id=1,
        delivery_id="delivery",
        owner="owner",
        repo_name="repo",
        pr_number=42,
        head_sha="abc123",
    )

    assert len(clients) == 1
    assert clients[0].is_closed
    assert calls == list(responses)[:2 if oversized else 3]
    if oversized:
        pipeline.run.assert_not_awaited()
    else:
        pipeline.run.assert_awaited_once_with(settings, diff, delivery_id="delivery")
