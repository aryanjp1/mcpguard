"""SARIF 2.1.0 report generator for GitHub Security tab integration.

SARIF (Static Analysis Results Interchange Format) is the standard format
used by GitHub's code scanning feature. Outputting SARIF allows MCPShield
findings to appear directly in the GitHub Security tab as code scanning alerts.

Reference: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcpshield.scanner.finding import Finding, ScanResult
from mcpshield.utils.severity import Severity


_SARIF_SEVERITY_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}

_SECURITY_SEVERITY_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "9.0",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.5",
    Severity.INFO: "0.0",
}


def generate_sarif(result: ScanResult) -> dict[str, Any]:
    """Generate a SARIF 2.1.0 report from a scan result.

    Args:
        result: ScanResult containing all findings.

    Returns:
        SARIF-compliant dictionary ready for JSON serialization.
    """
    rules = _build_rules(result.findings)
    results = [_finding_to_sarif_result(f, result.config_path) for f in result.findings]

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCPShield",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/aryanjp1/mcpshield",
                        "rules": rules,
                    }
                },
                "results": results,
                "columnKind": "utf16CodeUnits",
            }
        ],
    }


def _build_rules(findings: list[Finding]) -> list[dict[str, Any]]:
    """Build the SARIF rules array from a set of findings.

    Deduplicates by rule_id so each rule appears once.

    Args:
        findings: All findings from the scan.

    Returns:
        List of SARIF rule descriptor objects.
    """
    seen: set[str] = set()
    rules: list[dict[str, Any]] = []

    for finding in findings:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)

        rules.append({
            "id": finding.rule_id,
            "name": finding.title.replace(" ", ""),
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.description},
            "defaultConfiguration": {
                "level": _SARIF_SEVERITY_MAP.get(finding.severity, "warning"),
            },
            "properties": {
                "tags": ["security", "mcp", finding.owasp_mcp],
                "security-severity": _SECURITY_SEVERITY_MAP.get(finding.severity, "5.0"),
                "owasp-mcp": finding.owasp_mcp,
            },
            "helpUri": (
                finding.references[0] if finding.references else
                "https://owasp.org/www-project-mcp-top-10/"
            ),
            "help": {
                "text": finding.remediation or "See OWASP MCP Top 10 for remediation guidance.",
                "markdown": (
                    f"**Remediation:** {finding.remediation}\n\n"
                    + (
                        "**References:**\n" + "\n".join(f"- {r}" for r in finding.references)
                        if finding.references else ""
                    )
                ),
            },
        })

    return rules


def _finding_to_sarif_result(finding: Finding, config_path: str) -> dict[str, Any]:
    """Convert a single finding to a SARIF result object.

    Args:
        finding: Finding to convert.
        config_path: Source config file path for location reference.

    Returns:
        SARIF result dictionary.
    """
    return {
        "ruleId": finding.rule_id,
        "level": _SARIF_SEVERITY_MAP.get(finding.severity, "warning"),
        "message": {
            "text": (
                f"{finding.title}: {finding.detail}"
                if finding.detail
                else finding.title
            )
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": config_path,
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {"startLine": 1},
                },
                "logicalLocations": [
                    {
                        "name": finding.location or finding.server_name,
                        "kind": "member",
                    }
                ],
            }
        ],
        "properties": {
            "server_name": finding.server_name,
            "location": finding.location,
            "detail": finding.detail,
            "owasp_mcp": finding.owasp_mcp,
            "remediation": finding.remediation,
        },
    }


def write_sarif_report(result: ScanResult, output_path: Path) -> None:
    """Write a SARIF report to a file.

    Args:
        result: ScanResult to serialize.
        output_path: Path to write the .sarif file to.
    """
    data = generate_sarif(result)
    output_path.write_text(
        json.dumps(data, indent=2),
        encoding="utf-8",
    )
