"""Example: Scan a local MCP server config file."""

from pathlib import Path

from mcpshield import ScanEngine
from mcpshield.reports import render_scan_result, write_json_report


def main() -> None:
    engine = ScanEngine()

    # Scan a specific config file
    config_path = Path("./mcp-config.json")
    result = engine.scan_file(config_path)

    # Print to terminal
    render_scan_result(result)

    # Write JSON report
    write_json_report(result, Path("mcpshield-report.json"))
    print(f"Report saved: mcpshield-report.json")
    print(f"Score: {result.score}/100  Rating: {result.rating}")


if __name__ == "__main__":
    main()
