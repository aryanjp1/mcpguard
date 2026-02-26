"""JSON report generator for MCPShield scan results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcpshield.scanner.finding import ScanResult


def generate_json_report(result: ScanResult) -> dict[str, Any]:
    """Generate a full JSON-serializable report from a scan result.

    Args:
        result: ScanResult from the scanner engine.

    Returns:
        Dictionary suitable for JSON serialization.
    """
    return result.to_dict()


def write_json_report(result: ScanResult, output_path: Path) -> None:
    """Write a JSON report to a file.

    Args:
        result: ScanResult from the scanner engine.
        output_path: File path to write the JSON report to.
    """
    data = generate_json_report(result)
    output_path.write_text(
        json.dumps(data, indent=2, default=str),
        encoding="utf-8",
    )


def json_report_string(result: ScanResult, indent: int = 2) -> str:
    """Return the JSON report as a formatted string.

    Args:
        result: ScanResult to serialize.
        indent: JSON indentation level.

    Returns:
        Formatted JSON string.
    """
    return json.dumps(generate_json_report(result), indent=indent, default=str)
