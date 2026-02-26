"""Click-based CLI for MCPShield.

Commands:
  scan             Scan an MCP config file for security issues
  check-package    Check a specific npm package against the vulnerability DB
  init-policy      Generate a starter security policy YAML file
  validate-policy  Validate an existing policy YAML file
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

import click
from rich.console import Console

from mcpshield.reports.html_report import write_html_report
from mcpshield.reports.json_report import json_report_string, write_json_report
from mcpshield.reports.sarif import write_sarif_report
from mcpshield.reports.terminal import render_scan_result
from mcpshield.runtime.policy import Policy
from mcpshield.scanner.config_parser import ConfigParseError, get_default_config_paths
from mcpshield.scanner.engine import ScanEngine
from mcpshield.utils.patterns import KNOWN_VULNERABILITIES, find_version_in_package_spec
from mcpshield.utils.severity import Severity


console = Console()
err_console = Console(stderr=True)


@click.group()
@click.version_option(version="0.1.0", prog_name="mcpshield")
def cli() -> None:
    """MCPShield — Security scanner and runtime protection for MCP servers.

    Scans MCP server configuration files for vulnerabilities mapped to
    the OWASP MCP Top 10. Supports Claude Desktop, Cursor, and generic
    MCP configs.
    """


@cli.command()
@click.option(
    "--config", "-c",
    type=click.Path(exists=False, path_type=Path),
    default=None,
    help="Path to MCP config file. Auto-detects Claude Desktop / Cursor config if not set.",
)
@click.option(
    "--format", "-f",
    "output_format",
    type=click.Choice(["terminal", "json", "sarif", "html"], case_sensitive=False),
    default="terminal",
    show_default=True,
    help="Output format for the scan report.",
)
@click.option(
    "--output", "-o",
    type=click.Path(path_type=Path),
    default=None,
    help="Write report to this file. Required for non-terminal formats.",
)
@click.option(
    "--fail-on",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
    default=None,
    help="Exit with code 1 if any finding at this severity or higher is found.",
)
@click.option(
    "--skip-rules",
    default=None,
    help="Comma-separated list of rule IDs to skip (e.g. MCPS-009,MCPS-011).",
)
@click.option(
    "--no-remediation",
    is_flag=True,
    default=False,
    help="Suppress remediation guidance in terminal output.",
)
def scan(
    config: Optional[Path],
    output_format: str,
    output: Optional[Path],
    fail_on: Optional[str],
    skip_rules: Optional[str],
    no_remediation: bool,
) -> None:
    """Scan an MCP server configuration for security vulnerabilities.

    By default, auto-detects your Claude Desktop or Cursor MCP config.

    Examples:

    \b
      mcpshield scan
      mcpshield scan --config ./mcp-config.json
      mcpshield scan --format json --output report.json
      mcpshield scan --format sarif --output report.sarif
      mcpshield scan --format html --output report.html
      mcpshield scan --fail-on critical
    """
    skip_list = [r.strip() for r in skip_rules.split(",")] if skip_rules else None
    engine = ScanEngine(skip_rules=skip_list)

    if config is not None:
        if not config.exists():
            err_console.print(f"[red]Error:[/red] Config file not found: {config}")
            sys.exit(2)
        try:
            result = engine.scan_file(config)
        except ConfigParseError as e:
            err_console.print(f"[red]Parse error:[/red] {e}")
            sys.exit(2)
    else:
        paths = get_default_config_paths()
        if not paths:
            err_console.print(
                "[red]No MCP config found.[/red] Use --config to specify a path.\n"
                "Searched: Claude Desktop and Cursor default config locations."
            )
            sys.exit(2)
        try:
            result = engine.scan_file(paths[0])
        except ConfigParseError as e:
            err_console.print(f"[red]Parse error:[/red] {e}")
            sys.exit(2)

    # Render output
    if output_format == "terminal":
        render_scan_result(result, console=console, show_remediation=not no_remediation)
        if output:
            # Also write JSON sidecar when terminal format is chosen with --output
            write_json_report(result, output)
            console.print(f"[dim]Full report saved:[/dim] {output}")

    elif output_format == "json":
        report_str = json_report_string(result)
        if output:
            output.write_text(report_str, encoding="utf-8")
            console.print(f"JSON report saved: {output}")
        else:
            print(report_str)

    elif output_format == "sarif":
        if output is None:
            ts = datetime.now().strftime("%Y-%m-%d")
            output = Path(f"mcpshield-report-{ts}.sarif")
        write_sarif_report(result, output)
        console.print(f"SARIF report saved: {output}")

    elif output_format == "html":
        if output is None:
            ts = datetime.now().strftime("%Y-%m-%d")
            output = Path(f"mcpshield-report-{ts}.html")
        write_html_report(result, output)
        console.print(f"HTML report saved: {output}")

    # CI/CD exit code
    if fail_on:
        severity_order = ["info", "low", "medium", "high", "critical"]
        fail_index = severity_order.index(fail_on.lower())
        for finding in result.findings:
            sev_index = severity_order.index(finding.severity.value.lower())
            if sev_index >= fail_index:
                sys.exit(1)


@cli.command("check-package")
@click.argument("package")
def check_package(package: str) -> None:
    """Check an npm package against the MCPShield vulnerability database.

    PACKAGE is the npm package name, optionally with version (e.g.
    @modelcontextprotocol/server-filesystem@0.6.0).

    Examples:

    \b
      mcpshield check-package mcp-remote
      mcpshield check-package @modelcontextprotocol/server-filesystem
      mcpshield check-package mcp-remote@0.1.7
    """
    # Extract base package name and version
    base_name = package
    version_str: Optional[str] = None

    if "@" in package[1:]:
        # Has a version specifier after the initial @ (or no leading @)
        last_at = package.rfind("@")
        if last_at > 0:
            base_name = package[:last_at]
            version_str = package[last_at + 1:]

    vuln = KNOWN_VULNERABILITIES.get(base_name)

    if vuln is None:
        console.print(
            f"[green]No known vulnerabilities for [bold]{base_name}[/bold].[/green]"
        )
        console.print("[dim]Note: This only checks MCPShield's embedded database.[/dim]")
        return

    cve = vuln.get("cve") or "No CVE assigned"
    sev = vuln.get("severity", "UNKNOWN")
    fixed_in = vuln.get("fixed_in", "unknown")
    affected = ", ".join(vuln.get("affected_versions", []))
    description = vuln.get("description", "")

    sev_color = "bold red" if sev == "CRITICAL" else "bold yellow"

    console.print(f"\n[bold]{base_name}[/bold]")
    console.print(f"  CVE:       {cve}")
    console.print(f"  Severity:  [{sev_color}]{sev}[/{sev_color}]")
    console.print(f"  Affected:  {affected}")
    console.print(f"  Fixed in:  {fixed_in}")
    console.print(f"  Detail:    {description}")

    if version_str:
        from mcpshield.utils.patterns import KNOWN_VULNERABILITIES as KV
        from mcpshield.scanner.rules.supply_chain import _is_affected_version
        affected_flag = _is_affected_version(base_name, version_str)
        if affected_flag:
            console.print(
                f"\n  [red]Version {version_str} is AFFECTED.[/red] "
                f"Upgrade to {fixed_in} or later."
            )
        else:
            console.print(f"\n  [green]Version {version_str} appears to be patched.[/green]")

    console.print()


@cli.command("init-policy")
@click.option(
    "--output", "-o",
    type=click.Path(path_type=Path),
    default=Path("policy.yaml"),
    show_default=True,
    help="Path to write the policy file.",
)
def init_policy(output: Path) -> None:
    """Generate a starter MCPShield security policy YAML file.

    Creates a policy.yaml with sensible defaults that you can customize
    for your environment.

    Examples:

    \b
      mcpshield init-policy
      mcpshield init-policy --output my-policy.yaml
    """
    template = """\
# MCPShield Security Policy
# Generated by: mcpshield init-policy
#
# This policy is enforced by MCPShield's runtime guard (MCPGuard).
# Load it with: policy = Policy.from_yaml("policy.yaml")

version: "1.0"

rules:
  # Tools that should never execute regardless of context
  blocked_tools:
    - "execute_command"
    - "run_shell"
    - "system_exec"
    - "eval_code"

  # Argument-level restrictions per tool
  tool_restrictions:
    filesystem_read:
      allowed_paths:
        - "/data/**"
        - "/public/**"
        - "/tmp/mcpshield/**"
      blocked_paths:
        - "~/.ssh/**"
        - "~/.aws/**"
        - "~/.gnupg/**"
        - "/etc/**"
        - "/root/**"
        - "/proc/**"
        - "/sys/**"

    http_request:
      allowed_domains:
        - "api.github.com"
        - "api.openai.com"
        - "api.anthropic.com"
      blocked_domains:
        - "169.254.169.254"
        - "metadata.google.internal"
        - "localhost"
        - "127.0.0.1"
        - "0.0.0.0"

  # Rate limits (format: N/unit where unit is second/minute/hour/day)
  rate_limits:
    default: 100/minute
    per_tool:
      database_query: 20/minute
      send_email: 5/minute
      http_request: 30/minute

  # Tools requiring explicit human approval before execution
  approval_required:
    - "delete_file"
    - "send_email"
    - "modify_database"
    - "create_user"
    - "grant_permission"

  # Audit logging configuration
  audit:
    enabled: true
    log_file: "mcpshield_audit.jsonl"
    log_level: "all"  # all | tool_calls | blocked_only
"""
    if output.exists():
        if not click.confirm(f"{output} already exists. Overwrite?"):
            console.print("Aborted.")
            return

    output.write_text(template, encoding="utf-8")
    console.print(f"[green]Policy file written:[/green] {output}")


@cli.command("validate-policy")
@click.argument("policy_file", type=click.Path(exists=True, path_type=Path))
def validate_policy(policy_file: Path) -> None:
    """Validate an existing MCPShield policy YAML file.

    Checks the policy for syntax errors and unknown fields.

    Examples:

    \b
      mcpshield validate-policy policy.yaml
    """
    try:
        policy = Policy.from_yaml(str(policy_file))
        console.print(f"[green]Policy file is valid.[/green] Version: {policy.version}")
        console.print(f"  Blocked tools: {len(policy.rules.blocked_tools)}")
        console.print(f"  Tool restrictions: {len(policy.rules.tool_restrictions)}")
        console.print(f"  Approval required: {len(policy.rules.approval_required)}")
        console.print(f"  Audit logging: {'enabled' if policy.rules.audit.enabled else 'disabled'}")
    except (FileNotFoundError, ValueError) as e:
        err_console.print(f"[red]Policy validation failed:[/red] {e}")
        sys.exit(1)
