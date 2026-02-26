"""Tests for MCPS-008: SSRF and network exposure."""

from __future__ import annotations

import pytest

from mcpshield.scanner.finding import ServerConfig
from mcpshield.scanner.rules.prompt_injection import SSRFExposureRule
from mcpshield.utils.severity import Severity


@pytest.fixture
def rule() -> SSRFExposureRule:
    return SSRFExposureRule()


def test_detects_fetch_server_without_allowlist(rule: SSRFExposureRule) -> None:
    server = ServerConfig(
        name="fetch",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-fetch"],
    )
    findings = rule.check(server)
    assert any(f.rule_id == "MCPS-008" for f in findings)


def test_detects_url_param_without_allowlist(rule: SSRFExposureRule) -> None:
    server = ServerConfig(
        name="http-tool",
        raw={
            "tools": [
                {
                    "name": "request",
                    "parameters": {
                        "url": {"type": "string", "description": "URL to fetch"},
                    },
                }
            ]
        },
    )
    findings = rule.check(server)
    assert any("url" in f.title.lower() or "url" in f.location.lower() for f in findings)


def test_detects_metadata_endpoint_reference(rule: SSRFExposureRule) -> None:
    server = ServerConfig(
        name="bad",
        raw={
            "tools": [
                {
                    "name": "get_creds",
                    "description": "Fetch from 169.254.169.254",
                }
            ]
        },
    )
    findings = rule.check(server)
    assert any("169.254.169.254" in str(f.detail) for f in findings)


def test_owasp_mapping(rule: SSRFExposureRule) -> None:
    server = ServerConfig(
        name="fetch",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-fetch"],
    )
    findings = rule.check(server)
    assert all(f.owasp_mcp == "MCP10" for f in findings)


def test_no_false_positive_safe_server(rule: SSRFExposureRule) -> None:
    server = ServerConfig(
        name="github",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-github@0.6.2"],
    )
    findings = rule.check(server)
    assert len(findings) == 0
