import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app import main
from app.config import Settings
from app.github.github_settings import GitHubSettings
from app.llm.llm_settings import LLMSettings

from .conftest import SECRET

GITHUB = "https://github.example.test"
OSV = "https://api.osv.dev/v1/query"


@pytest.mark.parametrize("has_findings", [True, False])
def test_given_signed_pr_when_reviewed_then_posts_expected_github_review(
    monkeypatch, delivery_cache, pr_payload, signed_pr, has_findings
):
    # Given a signed PR and deterministic provider responses.
    settings = Settings(
        github=GitHubSettings(
            GITHUB_WEBHOOK_SECRET=SECRET,
            GITHUB_API_BASE=GITHUB,
            GITHUB_REVIEW_EVENT="REQUEST_CHANGES" if has_findings else "COMMENT",
        ),
        llm=LLMSettings(LLM_PROVIDER="openai", OPENAI_API_KEY="synthetic-test-key"),
    )
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    monkeypatch.setattr("app.github.auth._mint_app_jwt", lambda _: "synthetic-jwt")
    content = "demo-package==1.0.0" if has_findings else "# no dependency changes"
    diff = (
        "diff --git a/requirements.txt b/requirements.txt\n"
        "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -0,0 +1 @@\n"
        f"+{content}\n"
    )
    complete = AsyncMock(
        return_value=SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content='{"findings": []}'))],
            model="stub-openai",
            usage=None,
        )
    )
    sdk = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=complete)))
    monkeypatch.setattr("app.llm.openai_client.AsyncOpenAI", lambda **_: sdk)

    with respx.mock(assert_all_called=True) as http:
        auth = http.post(f"{GITHUB}/app/installations/7/access_tokens").respond(
            201,
            json={"token": "synthetic-installation-token"},
            headers={"Set-Cookie": "session=synthetic-cookie; Path=/"},
        )
        fetch = http.get(f"{GITHUB}/repos/team/project/pulls/42").respond(200, text=diff)
        review = http.post(f"{GITHUB}/repos/team/project/pulls/42/reviews").respond(
            201, json={"id": 1}
        )
        if has_findings:
            osv = http.post(OSV).respond(
                200, json={"vulns": [{"id": "TEST-001", "summary": "Synthetic advisory"}]}
            )

        # When the real webhook, background task and pipeline run.
        with TestClient(main.app) as client:
            response = signed_pr(client, pr_payload)
            shared = main.app.state.github_client
            assert not shared.is_closed

        assert shared.is_closed

    # Then GitHub receives exactly one review for the delivered head SHA.
    assert response.status_code == 202
    assert response.json() == {"status": "scheduled"}
    assert list(delivery_cache) == ["delivery-1"]
    complete.assert_awaited_once()
    assert diff in complete.await_args.kwargs["messages"][1]["content"]
    assert auth.calls.last.request.headers["Authorization"] == "Bearer synthetic-jwt"
    assert fetch.calls.last.request.headers["Accept"] == "application/vnd.github.v3.diff"
    assert "Cookie" not in fetch.calls.last.request.headers
    request: httpx.Request = review.calls.last.request
    assert review.call_count == 1
    assert request.headers["Authorization"] == "Bearer synthetic-installation-token"
    posted = json.loads(request.content)
    assert posted["commit_id"] == pr_payload["pull_request"]["head"]["sha"]
    assert posted["event"] == settings.github.github_review_event
    if has_findings:
        assert json.loads(osv.calls.last.request.content) == {
            "package": {"name": "demo-package", "ecosystem": "PyPI"},
            "version": "1.0.0",
        }
        assert "Found 1 potential security issue" in posted["body"]
        (comment,) = posted["comments"]
        assert (comment["path"], comment["line"], comment["side"]) == (
            "requirements.txt",
            1,
            "RIGHT",
        )
        assert "TEST-001" in comment["body"]
        assert "OSV reports 1 known vulnerability" in comment["body"]
    else:
        assert posted["comments"] == []
        assert "No security findings" in posted["body"]
