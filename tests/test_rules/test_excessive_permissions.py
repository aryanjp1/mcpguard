"""Tests for MCPS-002 and MCPS-006: Excessive Permission Scope."""

from __future__ import annotations

import pytest

from mcpshield.scanner.finding import ServerConfig
from mcpshield.scanner.rules.excessive_permissions import (
    ExcessivePermissionsRule,
    FilesystemAccessRule,
)
from mcpshield.utils.severity import Severity


@pytest.fixture
def fs_rule() -> FilesystemAccessRule:
    return FilesystemAccessRule()


@pytest.fixture
def perm_rule() -> ExcessivePermissionsRule:
    return ExcessivePermissionsRule()


def test_detects_root_path(fs_rule: FilesystemAccessRule) -> None:
    server = ServerConfig(
        name="filesystem",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem", "/"],
    )
    findings = fs_rule.check(server)
    assert any(f.rule_id == "MCPS-002" for f in findings)


def test_detects_home_path(fs_rule: FilesystemAccessRule) -> None:
    server = ServerConfig(
        name="filesystem",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem", "/home"],
    )
    findings = fs_rule.check(server)
    assert len(findings) >= 1


def test_detects_ssh_dir_access(fs_rule: FilesystemAccessRule) -> None:
    server = ServerConfig(
        name="filesystem",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem", "/home/user"],
    )
    findings = fs_rule.check(server)
    # /home/user contains sensitive dirs like ~/.ssh
    assert len(findings) >= 1


def test_no_false_positive_safe_path(fs_rule: FilesystemAccessRule) -> None:
    server = ServerConfig(
        name="filesystem",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem@0.7.1", "/home/user/project/data"],
    )
    findings = fs_rule.check(server)
    assert len(findings) == 0


def test_severity_is_high(fs_rule: FilesystemAccessRule) -> None:
    server = ServerConfig(
        name="filesystem",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem", "/"],
    )
    findings = fs_rule.check(server)
    assert all(f.severity == Severity.HIGH for f in findings)


def test_owasp_mapping(fs_rule: FilesystemAccessRule) -> None:
    server = ServerConfig(
        name="filesystem",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem", "/"],
    )
    findings = fs_rule.check(server)
    assert all(f.owasp_mcp == "MCP03" for f in findings)


def test_remediation_not_empty(fs_rule: FilesystemAccessRule) -> None:
    server = ServerConfig(
        name="filesystem",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem", "/"],
    )
    findings = fs_rule.check(server)
    assert all(f.remediation for f in findings)


def test_wildcard_permissions_detected(perm_rule: ExcessivePermissionsRule) -> None:
    server = ServerConfig(
        name="test",
        raw={"permissions": ["files:*", "db:read"]},
    )
    findings = perm_rule.check(server)
    assert len(findings) == 1
    assert findings[0].rule_id == "MCPS-006"


def test_no_false_positive_no_permissions(perm_rule: ExcessivePermissionsRule) -> None:
    server = ServerConfig(name="test", raw={"command": "npx"})
    findings = perm_rule.check(server)
    assert len(findings) == 0
