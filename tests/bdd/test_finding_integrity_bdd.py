import asyncio
import json
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from app.config import Settings
from app.diff import parse_diff
from app.github.client import _format_comment_body
from app.llm.base import LLMResponse
from app.llm.llm_settings import LLMSettings
from app.review.pipeline import ReviewPipeline
from app.review.registry import ReviewerRegistry
from app.review.reviewers.deps import DepRef, extract_added_deps, query_osv
from app.review.reviewers.llm import LLMReviewer
from app.review.reviewers.secrets import SecretScanner, scan

SYNTHETIC_KEY = "AKIA" + "0" * 16
DIFF = rf"""diff --git "a/caf\303\251 name.txt" "b/caf\303\251 name.txt"
--- "a/caf\303\251 name.txt"
+++ "b/caf\303\251 name.txt"
@@ -1,2 +1,3 @@
 unchanged
-{SYNTHETIC_KEY}
\ No newline at end of file
+{SYNTHETIC_KEY}
+second added line
\ No newline at end of file
@@ -9,1 +10,2 @@
 context
+++ {SYNTHETIC_KEY}
diff --git a/deleted.txt b/deleted.txt
--- a/deleted.txt
+++ /dev/null
@@ -1 +0,0 @@
-{SYNTHETIC_KEY}
diff --git a/image.png b/image.png
Binary files a/image.png and b/image.png differ
"""


async def test_given_mixed_diff_and_llm_results_when_reviewed_then_only_added_findings_survive(
    monkeypatch, caplog
):
    # Given a multi-hunk diff with a quoted path, a deleted file, and a binary file.
    file, deleted, binary = parse_diff(DIFF)
    assert file.path == "café name.txt"
    assert file.added_lines == {2, 3, 11}
    assert file.removed_count == 1
    assert not deleted.path and not deleted.added_lines
    assert binary.is_binary and not binary.added_lines

    finding = {
        "file": file.path,
        "line": 2,
        "severity": "medium",
        "vulnerability_class": "hardcoded-secret",
        "title": "Duplicate signal",
        "explanation": "Synthetic explanation",
        "recommendation": "Synthetic recommendation",
    }
    llm_items = [
        finding,
        finding | {"line": 3, "title": "Valid independent finding"},
        finding | {"line": 1},
        finding | {"file": "deleted.txt"},
        finding | {"file": "image.png"},
        finding | {"line": 11, "severity": "invalid"},
        "not a finding",
    ]
    response = LLMResponse(json.dumps({"findings": llm_items}), "test-model")
    provider = SimpleNamespace(
        provider="openai", model="test-model", complete=AsyncMock(return_value=response)
    )
    settings = Settings(llm=LLMSettings(OPENAI_API_KEY="synthetic"))
    registry = ReviewerRegistry()
    registry.register(SecretScanner())
    registry.register(LLMReviewer(settings, client=provider))
    monkeypatch.setattr(logging.getLogger("appsec_reviewer"), "propagate", True)
    caplog.set_level(logging.INFO, logger="appsec_reviewer")

    # When the pipeline combines findings from both reviewers.
    findings = await ReviewPipeline(registry).run(settings, DIFF)

    # Then only added lines survive, the stronger duplicate wins, and the key stays out of output.
    assert [(f.file, f.line, f.source, f.severity) for f in findings] == [
        (file.path, 2, "secret-scan", "high"),
        (file.path, 11, "secret-scan", "high"),
        (file.path, 3, "llm", "medium"),
    ]
    assert "secret pattern matched" in caplog.text
    assert SYNTHETIC_KEY not in caplog.text
    assert all(SYNTHETIC_KEY not in _format_comment_body(f) for f in findings)


@pytest.mark.parametrize(
    "value, severity, pattern",
    [
        ("ASIA" + "0" * 16, "high", "aws-access-key-id"),
        ("aws_secret=" + "A" * 40, "high", "aws-secret-access-key"),
        ("github_pat_" + "A" * 82, "high", "github-fine-grained-pat"),
        ("ghs_" + "A" * 36, "high", "github-app-token"),
        ("sk-proj-" + "A" * 20, "high", "openai-api-key"),
        ("sk_test_" + "A" * 20, "high", "stripe-secret"),
        ("xoxb-" + "0" * 10, "high", "slack-bot-token"),
        ("AIza" + "A" * 35, "high", "google-api-key"),
        ("-----BEGIN PRIVATE KEY-----", "critical", "private-key-block"),
    ],
)
def test_given_synthetic_credential_markers_when_scanned_then_findings_are_classified(
    value, severity, pattern
):
    # Given one synthetic marker on an added line.
    diff = f"diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -0,0 +1 @@\n+{value}\n"

    # When scanned, then the expected classification and severity do not expose the marker.
    (finding,) = scan(parse_diff(diff))
    assert (finding.line, finding.severity, finding.source) == (1, severity, "secret-scan")
    assert pattern in finding.title
    assert value not in _format_comment_body(finding)


def test_given_npm_manifest_when_scanned_then_only_added_versions_are_extracted():
    diff = """diff --git a/package.json b/package.json
--- a/package.json
+++ b/package.json
@@ -1,3 +1,5 @@
   "existing": "1.1.1",
-  "removed": "1.2.3",
+  "@scope/added": "2.0.0",
+  "another": "^3.0.0",
+  "local": "workspace:*",
   "unchanged": "1.0.0"
"""

    assert extract_added_deps(parse_diff(diff)) == [
        DepRef("package.json", 2, "npm", "@scope/added", "2.0.0"),
        DepRef("package.json", 3, "npm", "another", "3.0.0"),
    ]


async def test_given_mixed_osv_responses_when_querying_then_successful_results_survive():
    names = ["http-error", "timeout", "non-json", "wrong-shape", "clean", "flagged"]
    deps = [DepRef("requirements.txt", i, "PyPI", name, "1.0.0") for i, name in enumerate(names, 1)]
    requested = []
    responses = {
        "http-error": httpx.Response(503),
        "non-json": httpx.Response(200, text="not JSON"),
        "wrong-shape": httpx.Response(200, json=[]),
        "clean": httpx.Response(200, json={}),
        "flagged": httpx.Response(
            200,
            json={
                "vulns": [{"id": "TEST-123", "severity": [{"score": "9.1"}]}, {"id": "TEST-456"}]
            },
        ),
    }

    def handle(request):
        name = json.loads(request.content)["package"]["name"]
        requested.append(name)
        if name == "timeout":
            raise httpx.ReadTimeout("synthetic timeout")
        return responses[name]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        assert await query_osv([], Settings(), client=client) == []
        findings = await query_osv(deps, Settings(), client=client)

    assert requested == names
    (finding,) = findings
    assert (finding.file, finding.line, finding.severity) == ("requirements.txt", 6, "critical")
    assert "TEST-123" in finding.title
    assert "OSV reports 2 known vulnerabilities" in finding.explanation


async def test_given_many_osv_queries_when_one_is_slow_then_free_slots_keep_working():
    deps = [DepRef("requirements.txt", i, "PyPI", f"package-{i}", "1.0.0") for i in range(1, 10)]
    release_first_wave = asyncio.Event()
    last_started = asyncio.Event()
    requested = []
    completed = []
    in_flight = peak = 0

    async def handle(request):
        nonlocal in_flight, peak
        name = json.loads(request.content)["package"]["name"]
        requested.append(name)
        in_flight += 1
        peak = max(peak, in_flight)
        if len(requested) == 8:
            asyncio.get_running_loop().call_soon(release_first_wave.set)
        if name == deps[-1].name:
            last_started.set()

        await release_first_wave.wait()
        if name == deps[0].name:
            await last_started.wait()

        in_flight -= 1
        completed.append(name)
        return httpx.Response(200, json={"vulns": [{"id": "TEST-123"}]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        async with asyncio.timeout(5):
            findings = await query_osv(deps, Settings(), client=client)

    assert peak == 8
    assert sorted(requested) == sorted(dep.name for dep in deps)
    assert completed.index(deps[-1].name) < completed.index(deps[0].name)
    assert [finding.line for finding in findings] == [dep.line for dep in deps]
