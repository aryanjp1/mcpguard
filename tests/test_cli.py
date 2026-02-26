"""Tests for the MCPShield CLI commands using Click's test runner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from mcpshield.cli import cli


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


def test_cli_help(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "MCPShield" in result.output


def test_cli_version(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.output


def test_scan_command_with_config(runner: CliRunner, vulnerable_config_path: Path) -> None:
    result = runner.invoke(cli, ["scan", "--config", str(vulnerable_config_path)])
    assert result.exit_code == 0
    assert "MCPShield" in result.output


def test_scan_command_json_output(runner: CliRunner, vulnerable_config_path: Path, tmp_path: Path) -> None:
    output_file = tmp_path / "report.json"
    result = runner.invoke(
        cli,
        ["scan", "--config", str(vulnerable_config_path), "--format", "json", "--output", str(output_file)],
    )
    assert result.exit_code == 0
    assert output_file.exists()
    data = json.loads(output_file.read_text())
    assert "findings" in data


def test_scan_command_json_to_stdout(runner: CliRunner, vulnerable_config_path: Path) -> None:
    result = runner.invoke(
        cli,
        ["scan", "--config", str(vulnerable_config_path), "--format", "json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "score" in data


def test_scan_command_sarif_output(runner: CliRunner, vulnerable_config_path: Path, tmp_path: Path) -> None:
    output_file = tmp_path / "report.sarif"
    result = runner.invoke(
        cli,
        ["scan", "--config", str(vulnerable_config_path), "--format", "sarif", "--output", str(output_file)],
    )
    assert result.exit_code == 0
    assert output_file.exists()
    data = json.loads(output_file.read_text())
    assert data["version"] == "2.1.0"


def test_scan_command_html_output(runner: CliRunner, vulnerable_config_path: Path, tmp_path: Path) -> None:
    output_file = tmp_path / "report.html"
    result = runner.invoke(
        cli,
        ["scan", "--config", str(vulnerable_config_path), "--format", "html", "--output", str(output_file)],
    )
    assert result.exit_code == 0
    assert output_file.exists()
    assert "MCPShield" in output_file.read_text()


def test_scan_command_fail_on_critical(runner: CliRunner, vulnerable_config_path: Path) -> None:
    result = runner.invoke(
        cli,
        ["scan", "--config", str(vulnerable_config_path), "--fail-on", "critical"],
    )
    # Should exit with code 1 because vulnerable config has critical findings
    assert result.exit_code == 1


def test_scan_command_no_fail_on_secure(runner: CliRunner, secure_config_path: Path) -> None:
    result = runner.invoke(
        cli,
        ["scan", "--config", str(secure_config_path), "--fail-on", "critical"],
    )
    # Secure config should have no critical findings
    assert result.exit_code == 0


def test_scan_command_skip_rules(runner: CliRunner, vulnerable_config_path: Path) -> None:
    result = runner.invoke(
        cli,
        ["scan", "--config", str(vulnerable_config_path), "--format", "json",
         "--skip-rules", "MCPS-001,MCPS-002"],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    rule_ids = [f["rule_id"] for f in data["findings"]]
    assert "MCPS-001" not in rule_ids
    assert "MCPS-002" not in rule_ids


def test_scan_command_nonexistent_config(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["scan", "--config", "/nonexistent/path/config.json"])
    assert result.exit_code == 2
    assert "not found" in result.output.lower() or "Error" in result.output


def test_scan_no_remediation_flag(runner: CliRunner, vulnerable_config_path: Path) -> None:
    result = runner.invoke(
        cli,
        ["scan", "--config", str(vulnerable_config_path), "--no-remediation"],
    )
    assert result.exit_code == 0


def test_check_package_known_vulnerable(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["check-package", "mcp-remote"])
    assert result.exit_code == 0
    assert "CVE-2025-6514" in result.output


def test_check_package_with_affected_version(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["check-package", "mcp-remote@0.1.5"])
    assert result.exit_code == 0
    assert "AFFECTED" in result.output


def test_check_package_with_patched_version(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["check-package", "mcp-remote@0.1.9"])
    assert result.exit_code == 0
    assert "patched" in result.output.lower()


def test_check_package_unknown(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["check-package", "some-unknown-package"])
    assert result.exit_code == 0
    assert "No known vulnerabilities" in result.output


def test_init_policy_creates_file(runner: CliRunner, tmp_path: Path) -> None:
    output = tmp_path / "policy.yaml"
    result = runner.invoke(cli, ["init-policy", "--output", str(output)])
    assert result.exit_code == 0
    assert output.exists()
    assert "blocked_tools" in output.read_text()


def test_validate_policy_valid(runner: CliRunner, tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text("""
version: "1.0"
rules:
  blocked_tools:
    - run_shell
  audit:
    enabled: true
    log_file: audit.jsonl
    log_level: all
""")
    result = runner.invoke(cli, ["validate-policy", str(policy_file)])
    assert result.exit_code == 0
    assert "valid" in result.output.lower()


def test_validate_policy_invalid(runner: CliRunner, tmp_path: Path) -> None:
    policy_file = tmp_path / "bad.yaml"
    policy_file.write_text("{ invalid yaml ::::")
    result = runner.invoke(cli, ["validate-policy", str(policy_file)])
    assert result.exit_code == 1
