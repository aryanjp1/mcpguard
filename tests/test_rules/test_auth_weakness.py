"""Tests for MCPS-005: Insufficient Authentication."""

from __future__ import annotations

import pytest

from mcpshield.scanner.finding import ServerConfig
from mcpshield.scanner.rules.auth_weakness import AuthWeaknessRule
from mcpshield.utils.severity import Severity


@pytest.fixture
def rule() -> AuthWeaknessRule:
    return AuthWeaknessRule()


def test_detects_http_non_tls(rule: AuthWeaknessRule) -> None:
    server = ServerConfig(
        name="http-server",
        transport="http",
        url="http://api.example.com:8080/mcp",
    )
    findings = rule.check(server)
    assert any(f.rule_id == "MCPS-005" for f in findings)
    assert all(f.severity == Severity.HIGH for f in findings)


def test_no_flag_for_https(rule: AuthWeaknessRule) -> None:
    server = ServerConfig(
        name="secure",
        transport="http",
        url="https://api.example.com:8080/mcp",
        env={"API_KEY": "${TOKEN}"},
    )
    findings = rule.check(server)
    # No HTTP-specific finding
    http_findings = [f for f in findings if "Unencrypted" in f.title]
    assert len(http_findings) == 0


def test_detects_all_interfaces(rule: AuthWeaknessRule) -> None:
    server = ServerConfig(
        name="exposed",
        raw={"host": "0.0.0.0", "port": 8080},
    )
    findings = rule.check(server)
    assert any("0.0.0.0" in f.detail for f in findings)


def test_no_flag_for_localhost(rule: AuthWeaknessRule) -> None:
    server = ServerConfig(
        name="local",
        transport="http",
        url="http://localhost:8080/mcp",
    )
    findings = rule.check(server)
    http_findings = [f for f in findings if "Unencrypted" in f.title]
    assert len(http_findings) == 0


def test_no_flag_for_stdio_server(rule: AuthWeaknessRule) -> None:
    server = ServerConfig(
        name="stdio-server",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-github@0.6.2"],
        transport="stdio",
    )
    findings = rule.check(server)
    assert len(findings) == 0


def test_correct_owasp_mapping(rule: AuthWeaknessRule) -> None:
    server = ServerConfig(
        name="http-server",
        transport="http",
        url="http://api.example.com/mcp",
    )
    findings = rule.check(server)
    assert all(f.owasp_mcp == "MCP05" for f in findings)
