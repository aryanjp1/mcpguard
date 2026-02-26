"""Tests for MCPS-003 and MCPS-012: Supply chain and known vulnerabilities."""

from __future__ import annotations

import pytest

from mcpshield.scanner.finding import ServerConfig
from mcpshield.scanner.rules.supply_chain import KnownVulnerablePackagesRule, UnverifiedNpxRule
from mcpshield.utils.severity import Severity


@pytest.fixture
def npx_rule() -> UnverifiedNpxRule:
    return UnverifiedNpxRule()


@pytest.fixture
def cve_rule() -> KnownVulnerablePackagesRule:
    return KnownVulnerablePackagesRule()


def test_detects_untrusted_package(npx_rule: UnverifiedNpxRule) -> None:
    server = ServerConfig(
        name="untrusted",
        command="npx",
        args=["-y", "some-random-mcp-server"],
    )
    findings = npx_rule.check(server)
    assert len(findings) == 1
    assert findings[0].rule_id == "MCPS-003"
    assert findings[0].severity == Severity.HIGH


def test_detects_trusted_but_unpinned(npx_rule: UnverifiedNpxRule) -> None:
    server = ServerConfig(
        name="github",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-github"],
    )
    findings = npx_rule.check(server)
    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM


def test_no_finding_for_trusted_pinned(npx_rule: UnverifiedNpxRule) -> None:
    server = ServerConfig(
        name="github",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-github@0.6.2"],
    )
    findings = npx_rule.check(server)
    assert len(findings) == 0


def test_no_finding_for_non_npx_command(npx_rule: UnverifiedNpxRule) -> None:
    server = ServerConfig(
        name="node",
        command="node",
        args=["./server/index.js"],
    )
    findings = npx_rule.check(server)
    assert len(findings) == 0


def test_correct_owasp_mapping_npx(npx_rule: UnverifiedNpxRule) -> None:
    server = ServerConfig(
        name="test",
        command="npx",
        args=["-y", "random-package"],
    )
    findings = npx_rule.check(server)
    assert all(f.owasp_mcp == "MCP08" for f in findings)


def test_detects_known_cve_package(cve_rule: KnownVulnerablePackagesRule) -> None:
    server = ServerConfig(
        name="remote",
        command="npx",
        args=["-y", "mcp-remote@0.1.5", "http://example.com/mcp"],
    )
    findings = cve_rule.check(server)
    assert len(findings) == 1
    assert findings[0].rule_id == "MCPS-012"
    assert findings[0].severity == Severity.CRITICAL


def test_no_finding_for_patched_version(cve_rule: KnownVulnerablePackagesRule) -> None:
    server = ServerConfig(
        name="remote",
        command="npx",
        args=["-y", "mcp-remote@0.1.9", "http://example.com/mcp"],
    )
    findings = cve_rule.check(server)
    assert len(findings) == 0


def test_cve_detail_contains_cve_id(cve_rule: KnownVulnerablePackagesRule) -> None:
    server = ServerConfig(
        name="remote",
        command="npx",
        args=["-y", "mcp-remote@0.1.5"],
    )
    findings = cve_rule.check(server)
    assert any("CVE-2025-6514" in f.detail for f in findings)


def test_cve_owasp_mapping(cve_rule: KnownVulnerablePackagesRule) -> None:
    server = ServerConfig(
        name="remote",
        command="npx",
        args=["-y", "mcp-remote@0.1.5"],
    )
    findings = cve_rule.check(server)
    assert all(f.owasp_mcp == "MCP08" for f in findings)
