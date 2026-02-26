"""Tests for MCPS-001: Token Mismanagement and Secret Exposure."""

from __future__ import annotations

import pytest

from mcpshield.scanner.finding import ServerConfig
from mcpshield.scanner.rules.token_exposure import TokenExposureRule
from mcpshield.utils.severity import Severity


@pytest.fixture
def rule() -> TokenExposureRule:
    return TokenExposureRule()


def test_detects_github_pat(rule: TokenExposureRule) -> None:
    server = ServerConfig(
        name="github",
        env={"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"},
    )
    findings = rule.check(server)
    assert len(findings) == 1
    assert findings[0].rule_id == "MCPS-001"
    assert findings[0].severity == Severity.CRITICAL
    assert "GITHUB_PERSONAL_ACCESS_TOKEN" in findings[0].location


def test_detects_openai_key(rule: TokenExposureRule) -> None:
    server = ServerConfig(
        name="ai",
        env={"OPENAI_API_KEY": "sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF"},
    )
    findings = rule.check(server)
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL


def test_detects_aws_access_key(rule: TokenExposureRule) -> None:
    server = ServerConfig(
        name="aws",
        env={"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"},
    )
    findings = rule.check(server)
    assert len(findings) == 1


def test_detects_anthropic_key(rule: TokenExposureRule) -> None:
    server = ServerConfig(
        name="claude",
        env={"ANTHROPIC_API_KEY": "sk-ant-api03-abcdefghijklmnopqrstuvwxyz"},
    )
    findings = rule.check(server)
    assert len(findings) == 1


def test_no_false_positive_on_env_reference(rule: TokenExposureRule) -> None:
    """Environment variable references should not be flagged."""
    server = ServerConfig(
        name="secure",
        env={"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"},
    )
    findings = rule.check(server)
    assert len(findings) == 0


def test_no_false_positive_on_dollar_ref(rule: TokenExposureRule) -> None:
    server = ServerConfig(
        name="secure",
        env={"API_KEY": "$MY_API_KEY"},
    )
    findings = rule.check(server)
    assert len(findings) == 0


def test_no_false_positive_on_empty_env(rule: TokenExposureRule) -> None:
    server = ServerConfig(name="empty", env={})
    findings = rule.check(server)
    assert len(findings) == 0


def test_multiple_secrets_produce_multiple_findings(rule: TokenExposureRule) -> None:
    server = ServerConfig(
        name="multi",
        env={
            "GITHUB_TOKEN": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",
            "OPENAI_KEY": "sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF",
        },
    )
    findings = rule.check(server)
    assert len(findings) == 2


def test_correct_owasp_mapping(rule: TokenExposureRule) -> None:
    server = ServerConfig(
        name="test",
        env={"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"},
    )
    findings = rule.check(server)
    assert findings[0].owasp_mcp == "MCP01"


def test_secret_is_redacted_in_detail(rule: TokenExposureRule) -> None:
    """The actual secret value must not appear verbatim in the finding detail."""
    token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
    server = ServerConfig(
        name="test",
        env={"GITHUB_PERSONAL_ACCESS_TOKEN": token},
    )
    findings = rule.check(server)
    assert token not in findings[0].detail


def test_remediation_not_empty(rule: TokenExposureRule) -> None:
    server = ServerConfig(
        name="test",
        env={"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"},
    )
    findings = rule.check(server)
    assert findings[0].remediation != ""


def test_high_entropy_generic_password(rule: TokenExposureRule) -> None:
    """High-entropy value in password-named var should be flagged."""
    server = ServerConfig(
        name="test",
        env={"DB_PASSWORD": "xK9mP2qR7vN4wL8jF5hA3yB6tE1cD0sU"},
    )
    findings = rule.check(server)
    assert len(findings) == 1
