"""Example: Auto-detect and scan Claude Desktop or Cursor MCP config."""

from mcpshield import ScanEngine
from mcpshield.reports import render_scan_result
from mcpshield.scanner.config_parser import get_default_config_paths


def main() -> None:
    paths = get_default_config_paths()

    if not paths:
        print("No MCP config found. Is Claude Desktop or Cursor installed?")
        return

    engine = ScanEngine()

    for config_path in paths:
        print(f"\nScanning: {config_path}")
        result = engine.scan_file(config_path)
        render_scan_result(result)


if __name__ == "__main__":
    main()
