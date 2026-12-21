import pytest

from app.diff import parse_diff
from app.review.reviewers.secrets import scan

DIFF_WITH_SECRETS = """diff --git a/config.py b/config.py
index 1..2 100644
--- a/config.py
+++ b/config.py
@@ -1,2 +1,4 @@
 X = 1
+AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
+GITHUB_TOKEN = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
 Y = 2
"""

DIFF_WITHOUT_SECRETS = """diff --git a/util.py b/util.py
index 1..2 100644
--- a/util.py
+++ b/util.py
@@ -1,1 +1,2 @@
 import os
+x = "AKIA-not-a-real-key"
"""


def test_secret_scan_flags_known_patterns():
    findings = scan(parse_diff(DIFF_WITH_SECRETS))
    classes = {f.vulnerability_class for f in findings}
    titles = {f.title for f in findings}
    assert classes == {"hardcoded-secret"}
    assert any("aws-access-key-id" in t for t in titles)
    assert any("github-pat" in t for t in titles)
    # Both findings must be on `+` lines, not pre-existing context lines.
    assert {f.line for f in findings} == {2, 3}


def test_secret_scan_does_not_flag_obvious_non_secrets():
    findings = scan(parse_diff(DIFF_WITHOUT_SECRETS))
    assert findings == []


def test_secret_scan_uses_pattern_severity_for_private_key():
    diff = """diff --git a/key.pem b/key.pem
index 1..2 100644
--- a/key.pem
+++ b/key.pem
@@ -0,0 +1,2 @@
+-----BEGIN RSA PRIVATE KEY-----
+MIIEowIBAAKCAQEA
"""
    findings = scan(parse_diff(diff))
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert findings[0].line == 1


@pytest.mark.parametrize(
    "content",
    [
        "",
        "return value",
        "await github_pat_placeholder",
        "éAKIA" + "A" * 16,
        "AWS_SECRET:" + "A" * 39,
    ],
)
def test_secret_scan_rejects_clean_lines_and_partial_matches(content):
    assert scan(parse_diff(_single_line_diff(content))) == []


@pytest.mark.parametrize("prefix", ["AwS_sEcReT", "AWſ_ſK"])
def test_secret_scan_preserves_unicode_ignorecase(prefix):
    (finding,) = scan(parse_diff(_single_line_diff(f"{prefix}=" + "A" * 40)))
    assert finding.title == "Possible aws-secret-access-key committed"


@pytest.mark.parametrize("private_key_first", [True, False])
def test_secret_scan_uses_catalogue_order_not_text_order_or_severity(private_key_first):
    markers = ["-----BEGIN PRIVATE KEY-----", "ghp_" + "A" * 36]
    if not private_key_first:
        markers.reverse()
    (finding,) = scan(parse_diff(_single_line_diff(" ".join(markers))))
    assert finding.title == "Possible github-pat committed"
    assert finding.severity == "high"


def _single_line_diff(content: str) -> str:
    return f"diff --git a/config b/config\n--- a/config\n+++ b/config\n@@ -0,0 +1 @@\n+{content}\n"
