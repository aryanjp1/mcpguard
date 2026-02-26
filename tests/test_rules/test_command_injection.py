"""Tests for MCPS-004: Command Injection detection."""

from __future__ import annotations

import pytest

from mcpshield.scanner.finding import ServerConfig
from mcpshield.scanner.rules.command_injection import CommandInjectionRule
from mcpshield.utils.severity import Severity


@pytest.fixture
def rule() -> CommandInjectionRule:
    return CommandInjectionRule()


def test_detects_bash_c(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="shell",
        command="bash",
        args=["-c", "node ./server.js"],
    )
    findings = rule.check(server)
    assert any(f.rule_id == "MCPS-004" for f in findings)
    assert all(f.severity == Severity.CRITICAL for f in findings)


def test_detects_sh_c(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="shell",
        command="sh",
        args=["-c", "python server.py"],
    )
    findings = rule.check(server)
    assert len(findings) >= 1


def test_detects_cmd_c(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="win",
        command="cmd",
        args=["/c", "node server.js"],
    )
    findings = rule.check(server)
    assert len(findings) >= 1


def test_detects_pipe_in_arg(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="test",
        command="node",
        args=["server.js", "--input=data | cat /etc/passwd"],
    )
    findings = rule.check(server)
    assert len(findings) >= 1


def test_detects_semicolon_in_arg(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="test",
        command="node",
        args=["server.js", "arg; rm -rf /"],
    )
    findings = rule.check(server)
    assert len(findings) >= 1


def test_detects_backtick_substitution(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="test",
        command="node",
        args=["server.js", "`whoami`"],
    )
    findings = rule.check(server)
    assert len(findings) >= 1


def test_no_false_positive_safe_server(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="safe",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-github@0.6.2"],
    )
    findings = rule.check(server)
    assert len(findings) == 0


def test_no_false_positive_node_server(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="node",
        command="node",
        args=["./my-server/index.js"],
    )
    findings = rule.check(server)
    assert len(findings) == 0


def test_correct_owasp_mapping(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="shell",
        command="bash",
        args=["-c", "node server.js"],
    )
    findings = rule.check(server)
    assert all(f.owasp_mcp == "MCP04" for f in findings)


def test_remediation_present(rule: CommandInjectionRule) -> None:
    server = ServerConfig(
        name="shell",
        command="bash",
        args=["-c", "node server.js"],
    )
    findings = rule.check(server)
    assert all(f.remediation for f in findings)
