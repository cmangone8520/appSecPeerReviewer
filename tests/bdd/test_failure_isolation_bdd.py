import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import Settings
from app.exceptions import AuthenticationError
from app.github import auth
from app.github.github_settings import GitHubSettings
from app.logging_utils import get_delivery_id, reset_delivery_id, set_delivery_id
from app.models import Finding
from app.review.pipeline import ReviewPipeline
from app.review.registry import ReviewerRegistry
from app.review.tasks import run_review_safe

DIFF = """diff --git a/file.txt b/file.txt
--- a/file.txt
+++ b/file.txt
@@ -0,0 +1 @@
+new line
"""


@pytest.mark.parametrize("escaped", [False, True])
def test_given_github_app_key_when_minting_then_jwt_has_expected_claims(monkeypatch, escaped):
    # Given a locally generated key and fixed timestamp.
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    monkeypatch.setattr(auth, "time", SimpleNamespace(time=lambda: 1_000))
    settings = GitHubSettings(
        GITHUB_APP_ID="7",
        GITHUB_APP_PRIVATE_KEY=pem.replace("\n", "\\n") if escaped else pem,
        GITHUB_JWT_EXPIRY_SECONDS=500,
        GITHUB_JWT_CLOCK_SKEW_SECONDS=60,
    )

    # When a JWT is minted, then it verifies with the corresponding public key.
    token = auth._mint_app_jwt(settings)
    assert jwt.decode(
        token,
        private_key.public_key(),
        algorithms=["RS256"],
        options={"verify_exp": False},
    ) == {"iss": "7", "iat": 940, "exp": 1_500}


def test_given_missing_github_app_key_when_minting_then_authentication_fails():
    settings = GitHubSettings(GITHUB_APP_ID="7", GITHUB_APP_PRIVATE_KEY="")

    with pytest.raises(AuthenticationError, match="GITHUB_APP_PRIVATE_KEY"):
        auth._mint_app_jwt(settings)


async def test_given_one_reviewer_fails_when_pipeline_runs_then_healthy_finding_survives(
    monkeypatch, caplog
):
    # Given one failed reviewer and one healthy reviewer.
    finding = Finding(
        file="file.txt",
        line=1,
        severity="high",
        vulnerability_class="synthetic-finding",
        title="A finding",
        explanation="Fixture explanation",
        recommendation="Fixture recommendation",
    )
    failed = SimpleNamespace(name="failed", review=AsyncMock(side_effect=RuntimeError("offline")))
    healthy = SimpleNamespace(name="healthy", review=AsyncMock(return_value=[finding]))
    registry = ReviewerRegistry()
    registry.register(failed)
    registry.register(healthy)
    monkeypatch.setattr(logging.getLogger("appsec_reviewer"), "propagate", True)

    # When the pipeline runs, then the independent finding is still returned.
    assert await ReviewPipeline(registry).run(Settings(), DIFF) == [finding]
    failed.review.assert_awaited_once()
    healthy.review.assert_awaited_once()
    assert "reviewer failed reviewer=failed" in caplog.text


@pytest.mark.parametrize(
    "fail_at, status, expected_log",
    [(0, 401, "expected"), (1, 404, "expected"), (2, 422, "expected"), (1, None, "unexpected")],
)
async def test_given_github_failure_when_review_runs_then_stops_cleans_up_and_restores_context(
    monkeypatch, caplog, fail_at, status, expected_log
):
    # Given a transport that fails at one specific stage.
    calls = []
    successful = [(201, {"token": "synthetic"}), (200, DIFF), (201, {"id": 1})]

    def handle(request):
        stage = len(calls)
        calls.append((request.method, request.url.path, get_delivery_id()))
        if stage == fail_at:
            if status is None:
                raise httpx.ReadTimeout("simulated transport timeout")
            return httpx.Response(status, text="synthetic failure")
        code, body = successful[stage]
        if isinstance(body, str):
            return httpx.Response(code, text=body)
        return httpx.Response(code, json=body)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    monkeypatch.setattr(httpx, "AsyncClient", lambda **_: client)
    monkeypatch.setattr("app.github.auth._mint_app_jwt", lambda _: "synthetic-jwt")
    monkeypatch.setattr(logging.getLogger("appsec_reviewer"), "propagate", True)
    pipeline = SimpleNamespace(run=AsyncMock(return_value=[]))
    token = set_delivery_id("outer")
    try:
        # When the background wrapper runs the review.
        await run_review_safe(
            pipeline=pipeline,
            settings=Settings(github=GitHubSettings(GITHUB_API_BASE="https://github.example.test")),
            installation_id=7,
            delivery_id="inner",
            owner="team",
            repo_name="project",
            pr_number=42,
            head_sha="abc123",
        )
        assert get_delivery_id() == "outer"
    finally:
        reset_delivery_id(token)

    # Then processing stops at the failure and the transport is closed.
    assert (
        calls
        == [
            ("POST", "/app/installations/7/access_tokens", "inner"),
            ("GET", "/repos/team/project/pulls/42", "inner"),
            ("POST", "/repos/team/project/pulls/42/reviews", "inner"),
        ][: fail_at + 1]
    )
    assert client.is_closed
    assert pipeline.run.await_count == int(fail_at == 2)
    assert f"review failed ({expected_log}) delivery=inner" in caplog.text
