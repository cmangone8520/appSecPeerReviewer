import hashlib
import hmac
import json
from collections import OrderedDict

import pytest

from app import main

SECRET = "bdd-webhook-test-secret"


@pytest.fixture
def delivery_cache(monkeypatch):
    cache = OrderedDict()
    monkeypatch.setattr(main, "_DELIVERY_CACHE", cache)
    return cache


@pytest.fixture
def pr_payload():
    return {
        "action": "opened",
        "installation": {"id": 7},
        "repository": {"name": "project", "owner": {"login": "team"}},
        "pull_request": {"number": 42, "head": {"sha": "abc123"}},
    }


@pytest.fixture
def signed_pr():
    def send(client, payload, *, delivery_id="delivery-1", headers=None):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        signature = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        return client.post(
            "/webhook",
            content=body,
            headers={
                "X-GitHub-Delivery": delivery_id,
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": f"sha256={signature}",
                **(headers or {}),
            },
        )

    return send
