"""Tests for the core scanner engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcpshield.scanner.engine import ScanEngine, scan
from mcpshield.scanner.finding import ScanResult
from mcpshield.utils.severity import Severity


def test_engine_scans_vulnerable_config(vulnerable_config_path: Path) -> None:
    engine = ScanEngine()
    result = engine.scan_file(vulnerable_config_path)
    assert isinstance(result, ScanResult)
    assert len(result.findings) > 0
    assert result.score < 100


def test_engine_scans_secure_config(secure_config_path: Path) -> None:
    engine = ScanEngine()
    result = engine.scan_file(secure_config_path)
    assert isinstance(result, ScanResult)
    assert result.critical_count() == 0


def test_engine_returns_correct_server_count(vulnerable_config_path: Path) -> None:
    engine = ScanEngine()
    result = engine.scan_file(vulnerable_config_path)
    assert result.servers_found == 6


def test_engine_config_path_preserved(vulnerable_config_path: Path) -> None:
    engine = ScanEngine()
    result = engine.scan_file(vulnerable_config_path)
    assert str(vulnerable_config_path) in result.config_path


def test_engine_score_is_clamped_at_zero(vulnerable_config_path: Path) -> None:
    engine = ScanEngine()
    result = engine.scan_file(vulnerable_config_path)
    assert result.score >= 0


def test_engine_skip_rules(vulnerable_config_path: Path) -> None:
    engine_full = ScanEngine()
    engine_skip = ScanEngine(skip_rules=["MCPS-001"])

    result_full = engine_full.scan_file(vulnerable_config_path)
    result_skip = engine_skip.scan_file(vulnerable_config_path)

    full_token_findings = [f for f in result_full.findings if f.rule_id == "MCPS-001"]
    skip_token_findings = [f for f in result_skip.findings if f.rule_id == "MCPS-001"]

    assert len(full_token_findings) > 0
    assert len(skip_token_findings) == 0


def test_engine_scan_string() -> None:
    config_json = """
    {
        "mcpServers": {
            "test": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {"GITHUB_TOKEN": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"}
            }
        }
    }
    """
    engine = ScanEngine()
    result = engine.scan_string(config_json)
    assert result.critical_count() > 0


def test_engine_empty_config() -> None:
    engine = ScanEngine()
    result = engine.scan_string("{}")
    assert result.servers_found == 0
    assert len(result.findings) == 0
    assert result.score == 100


def test_engine_invalid_json_raises() -> None:
    from mcpshield.scanner.config_parser import ConfigParseError
    engine = ScanEngine()
    with pytest.raises(ConfigParseError):
        engine.scan_string("{ invalid json }")


def test_findings_sorted_by_severity(vulnerable_config_path: Path) -> None:
    engine = ScanEngine()
    result = engine.scan_file(vulnerable_config_path)
    sorted_findings = result.sorted_findings()
    severities = [f.severity.order for f in sorted_findings]
    assert severities == sorted(severities)


def test_scan_result_to_dict(vulnerable_config_path: Path) -> None:
    engine = ScanEngine()
    result = engine.scan_file(vulnerable_config_path)
    d = result.to_dict()
    assert "findings" in d
    assert "score" in d
    assert "rating" in d
    assert "summary" in d
    assert isinstance(d["findings"], list)


def test_file_not_found_raises() -> None:
    engine = ScanEngine()
    with pytest.raises(FileNotFoundError):
        engine.scan_file(Path("/nonexistent/path/config.json"))
