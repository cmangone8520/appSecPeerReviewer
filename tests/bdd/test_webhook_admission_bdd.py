import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app import main
from app.config import Settings
from app.github.github_settings import GitHubSettings
from app.review.registry import ReviewerRegistry

from .conftest import SECRET


@pytest.fixture
def admission(monkeypatch, delivery_cache):
    settings = Settings(
        github=GitHubSettings(GITHUB_WEBHOOK_SECRET=SECRET),
        MAX_WEBHOOK_BYTES=512,
        WEBHOOK_REPLAY_TTL_SECONDS=5,
        WEBHOOK_REPLAY_CACHE_SIZE=2,
    )
    clock = SimpleNamespace(now=0)
    scheduled = AsyncMock()
    monkeypatch.setattr(main, "time", SimpleNamespace(monotonic=lambda: clock.now))
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    monkeypatch.setattr(main, "build_default_registry", lambda _: ReviewerRegistry())
    monkeypatch.setattr(main, "run_review_safe", scheduled)
    with TestClient(main.app) as client:
        yield client, settings, clock, scheduled, delivery_cache


def test_given_an_authenticated_delivery_when_repeated_then_only_expired_repeats_run(
    admission, pr_payload, signed_pr
):
    # Given a delivery that has already scheduled a review.
    client, _, clock, scheduled, cache = admission
    assert signed_pr(client, pr_payload).json() == {"status": "scheduled"}

    # When it is repeated before the TTL, then it does not schedule a second review.
    clock.now = 4
    assert signed_pr(client, pr_payload).json() == {"status": "ignored duplicate delivery"}
    scheduled.assert_awaited_once()
    assert cache["delivery-1"] == 5

    # When the TTL expires, then the same delivery can be accepted again.
    clock.now = 5
    assert signed_pr(client, pr_payload).json() == {"status": "scheduled"}
    assert scheduled.await_count == 2


def test_given_full_replay_cache_when_new_delivery_arrives_then_oldest_is_evicted(
    admission, pr_payload, signed_pr
):
    # Given a cache at capacity.
    client, _, _, scheduled, cache = admission
    for delivery in ("oldest", "middle"):
        assert signed_pr(client, pr_payload, delivery_id=delivery).status_code == 202

    # When a new delivery arrives, then only the oldest record is evicted.
    assert signed_pr(client, pr_payload, delivery_id="latest").json() == {"status": "scheduled"}
    assert list(cache) == ["middle", "latest"]
    assert scheduled.await_count == 3


@pytest.mark.parametrize("configured, expected", [(True, 401), (False, 503)])
def test_given_authentication_is_unavailable_when_admitting_then_no_state_changes(
    admission, monkeypatch, pr_payload, signed_pr, configured, expected
):
    # Given rejected authentication or a server without a signing secret.
    client, settings, _, scheduled, cache = admission
    monkeypatch.setattr(main, "verify_signature", lambda *_: False)
    if not configured:
        settings.github.github_webhook_secret = ""

    # When a delivery is handled, then authentication fails without recording or dispatch.
    response = signed_pr(client, pr_payload)
    assert response.status_code == expected
    assert not cache
    scheduled.assert_not_awaited()


@pytest.mark.parametrize(
    "body, headers, expected",
    [
        (b"{}", {"Content-Length": "513"}, 413),
        (b" " * 513, {"Content-Length": "2"}, 413),
        (b"{}", {"Content-Length": "not-a-size"}, 400),
        (b"{}", {"Content-Length": "-1"}, 400),
        (b"{", {}, 400),
        (b"[]", {}, 400),
        (b"\xff", {}, 400),
        (b'{"action":"opened","pull_request":null}', {}, 400),
        (b'{"action":"opened","pull_request":{},"installation":{"id":"invalid"}}', {}, 400),
    ],
)
def test_given_bad_input_when_posted_then_no_review_is_scheduled(
    admission, signed_pr, body, headers, expected
):
    client, _, _, scheduled, _ = admission

    response = signed_pr(client, body, headers=headers)

    assert response.status_code == expected
    scheduled.assert_not_awaited()


def test_given_body_at_limit_when_signed_then_it_is_accepted(admission, pr_payload, signed_pr):
    client, settings, _, scheduled, _ = admission
    body = json.dumps(pr_payload).encode().ljust(settings.max_webhook_bytes)

    response = signed_pr(client, body)

    assert response.status_code == 202
    scheduled.assert_awaited_once()
