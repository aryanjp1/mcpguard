"""Tests for MCPShield report generators."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcpshield.reports.html_report import generate_html_report
from mcpshield.reports.json_report import generate_json_report, json_report_string
from mcpshield.reports.sarif import generate_sarif
from mcpshield.scanner.engine import ScanEngine
from mcpshield.scanner.finding import ScanResult


@pytest.fixture
def scan_result(vulnerable_config_path: Path) -> ScanResult:
    engine = ScanEngine()
    return engine.scan_file(vulnerable_config_path)


def test_json_report_is_valid_json(scan_result: ScanResult) -> None:
    report_str = json_report_string(scan_result)
    data = json.loads(report_str)
    assert "findings" in data
    assert "score" in data


def test_json_report_contains_all_findings(scan_result: ScanResult) -> None:
    data = generate_json_report(scan_result)
    assert len(data["findings"]) == len(scan_result.findings)


def test_json_report_summary_counts(scan_result: ScanResult) -> None:
    data = generate_json_report(scan_result)
    summary = data["summary"]
    assert summary["total"] == len(scan_result.findings)
    assert summary["critical"] == scan_result.critical_count()


def test_sarif_schema_version(scan_result: ScanResult) -> None:
    sarif = generate_sarif(scan_result)
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif


def test_sarif_has_runs(scan_result: ScanResult) -> None:
    sarif = generate_sarif(scan_result)
    assert len(sarif["runs"]) == 1


def test_sarif_tool_name(scan_result: ScanResult) -> None:
    sarif = generate_sarif(scan_result)
    tool = sarif["runs"][0]["tool"]["driver"]
    assert tool["name"] == "MCPShield"


def test_sarif_results_match_findings(scan_result: ScanResult) -> None:
    sarif = generate_sarif(scan_result)
    results = sarif["runs"][0]["results"]
    assert len(results) == len(scan_result.findings)


def test_sarif_rules_deduplicated(scan_result: ScanResult) -> None:
    sarif = generate_sarif(scan_result)
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    rule_ids = [r["id"] for r in rules]
    assert len(rule_ids) == len(set(rule_ids))


def test_html_report_is_valid_html(scan_result: ScanResult) -> None:
    html = generate_html_report(scan_result)
    assert html.startswith("<!DOCTYPE html>")
    assert "<title>MCPShield Security Report</title>" in html


def test_html_report_contains_score(scan_result: ScanResult) -> None:
    html = generate_html_report(scan_result)
    assert str(scan_result.score) in html


def test_html_report_escapes_special_chars() -> None:
    from mcpshield.scanner.finding import Finding, ScanResult
    from mcpshield.utils.severity import Severity

    finding = Finding(
        rule_id="MCPS-001",
        title='Test <script>alert("xss")</script>',
        description="Test &amp; description",
        severity=Severity.CRITICAL,
        owasp_mcp="MCP01",
        server_name="test",
    )
    result = ScanResult(
        config_path="/test",
        servers_found=1,
        findings=[finding],
        score=75,
        rating="GOOD",
    )
    html = generate_html_report(result)
    assert '<script>alert("xss")</script>' not in html
    assert "&lt;script&gt;" in html


def test_write_json_report(tmp_path: Path, scan_result: ScanResult) -> None:
    from mcpshield.reports.json_report import write_json_report
    output = tmp_path / "report.json"
    write_json_report(scan_result, output)
    assert output.exists()
    data = json.loads(output.read_text())
    assert "findings" in data


def test_write_sarif_report(tmp_path: Path, scan_result: ScanResult) -> None:
    from mcpshield.reports.sarif import write_sarif_report
    output = tmp_path / "report.sarif"
    write_sarif_report(scan_result, output)
    assert output.exists()
    data = json.loads(output.read_text())
    assert "version" in data


def test_write_html_report(tmp_path: Path, scan_result: ScanResult) -> None:
    from mcpshield.reports.html_report import write_html_report
    output = tmp_path / "report.html"
    write_html_report(scan_result, output)
    assert output.exists()
    assert "MCPShield" in output.read_text()
