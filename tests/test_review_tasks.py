from unittest.mock import AsyncMock

import httpx
import pytest

from app.config import Settings
from app.github import get_installation_token, get_pr_diff, post_review
from app.github.github_settings import GitHubSettings
from app.review.review_settings import ReviewSettings
from app.review.tasks import _run_review, run_review_safe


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


@pytest.mark.parametrize("first_result", ["success", "oversized", "error"])
async def test_reviews_borrow_one_github_client(monkeypatch, first_result):
    settings = Settings(
        github=GitHubSettings(
            GITHUB_API_BASE="https://api.example.test",
            GITHUB_AUTH_HTTP_TIMEOUT=2,
            GITHUB_HTTP_TIMEOUT=7,
        ),
        review=ReviewSettings(MAX_DIFF_BYTES=10),
    )
    calls = []
    pipeline = AsyncMock()
    pipeline.run.return_value = []

    def handle(request):
        path = request.url.path
        calls.append(path)
        auth = path.endswith("/access_tokens")
        assert request.extensions["timeout"] == dict.fromkeys(
            ("connect", "read", "write", "pool"), 2 if auth else 7
        )
        if auth:
            assert request.headers["Authorization"] == "Bearer app-jwt"
            return httpx.Response(201, json={"token": f"token-{path.split('/')[3]}"})
        first_review = "/pulls/42" in path
        expected_token = "token-1" if first_review else "token-2"
        assert request.headers["Authorization"] == f"Bearer {expected_token}"
        if request.method == "GET":
            if first_review and first_result == "error":
                return httpx.Response(404)
            if first_review and first_result == "oversized":
                return httpx.Response(200, text="this diff is too long")
            return httpx.Response(200, text="sample")
        return httpx.Response(201, json={"id": 1})

    monkeypatch.setattr("app.github.auth._mint_app_jwt", lambda _: "app-jwt")
    shared = httpx.AsyncClient(transport=httpx.MockTransport(handle), timeout=99)
    async with shared:
        for installation_id, pr_number in [(1, 42), (2, 43)]:
            await run_review_safe(
                pipeline=pipeline,
                settings=settings,
                installation_id=installation_id,
                delivery_id=f"delivery-{installation_id}",
                owner="owner",
                repo_name="repo",
                pr_number=pr_number,
                head_sha="abc123",
                github_client=shared,
            )
            assert not shared.is_closed
            assert "Authorization" not in shared.headers
            assert shared.timeout == httpx.Timeout(99)

    first_calls = ["/app/installations/1/access_tokens", "/repos/owner/repo/pulls/42"]
    if first_result == "success":
        first_calls.append("/repos/owner/repo/pulls/42/reviews")
    assert calls == [
        *first_calls,
        "/app/installations/2/access_tokens",
        "/repos/owner/repo/pulls/43",
        "/repos/owner/repo/pulls/43/reviews",
    ]
    assert pipeline.run.await_count == (2 if first_result == "success" else 1)


async def test_standalone_github_calls_close_their_own_clients(monkeypatch):
    settings = GitHubSettings(GITHUB_API_BASE="https://api.example.test")
    created = []
    responses = iter(
        [
            httpx.Response(201, json={"token": "install-token"}),
            httpx.Response(200, text="sample diff"),
            httpx.Response(201, json={"id": 1}),
        ]
    )
    real_client = httpx.AsyncClient

    def make_client(**kwargs):
        client = real_client(transport=httpx.MockTransport(lambda _: next(responses)), **kwargs)
        created.append(client)
        return client

    monkeypatch.setattr(httpx, "AsyncClient", make_client)
    monkeypatch.setattr("app.github.auth._mint_app_jwt", lambda _: "app-jwt")

    token = await get_installation_token(settings, 1)
    assert token.token == "install-token"
    assert len(created) == 1 and created[-1].is_closed
    assert await get_pr_diff(settings, token.token, "owner", "repo", 42) == "sample diff"
    assert len(created) == 2 and created[-1].is_closed
    assert await post_review(
        settings, token.token, "owner", "repo", 42, commit_id="abc123", body="", findings=[]
    ) == {"id": 1}
    assert len(created) == 3 and created[-1].is_closed
