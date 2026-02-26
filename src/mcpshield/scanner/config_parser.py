"""MCP server configuration parser.

Supports parsing of:
- Claude Desktop config (claude_desktop_config.json)
- Cursor MCP config (~/.cursor/mcp.json)
- Generic MCP JSON configs
- YAML-based MCP configs

All parsed configs are normalized into a list of ServerConfig objects
for uniform processing by the scanner rules.
"""

from __future__ import annotations

import json
import platform
import sys
from pathlib import Path
from typing import Any, Optional

import yaml

from mcpshield.scanner.finding import ServerConfig


class ConfigParseError(Exception):
    """Raised when a config file cannot be parsed."""


def get_default_config_paths() -> list[Path]:
    """Return platform-specific default MCP config file locations.

    Searches for configs in standard locations for Claude Desktop and Cursor
    on the current operating system.

    Returns:
        List of Path objects for known config locations that exist on disk.
    """
    system = platform.system()
    home = Path.home()
    candidates: list[Path] = []

    if system == "Darwin":
        # macOS
        candidates = [
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            home / ".cursor" / "mcp.json",
            home / ".config" / "claude" / "claude_desktop_config.json",
        ]
    elif system == "Windows":
        appdata = Path.home() / "AppData" / "Roaming"
        candidates = [
            appdata / "Claude" / "claude_desktop_config.json",
            home / ".cursor" / "mcp.json",
        ]
    else:
        # Linux and other Unix-like systems
        candidates = [
            home / ".config" / "claude" / "claude_desktop_config.json",
            home / ".config" / "Claude" / "claude_desktop_config.json",
            home / ".cursor" / "mcp.json",
            home / ".config" / "cursor" / "mcp.json",
            # Flatpak/snap installations
            home / ".var" / "app" / "com.anthropic.Claude" / "config" / "claude_desktop_config.json",
        ]

    return [p for p in candidates if p.exists()]


def parse_config_file(config_path: Path) -> list[ServerConfig]:
    """Parse an MCP config file and return normalized server configs.

    Automatically detects the format (JSON or YAML) and the config schema
    (Claude Desktop, Cursor, or generic) based on the file content.

    Args:
        config_path: Path to the MCP configuration file.

    Returns:
        List of parsed ServerConfig objects.

    Raises:
        ConfigParseError: If the file cannot be read or parsed.
        FileNotFoundError: If the config file does not exist.
    """
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    try:
        raw_content = config_path.read_text(encoding="utf-8")
    except OSError as e:
        raise ConfigParseError(f"Cannot read config file: {e}") from e

    suffix = config_path.suffix.lower()

    if suffix in (".yaml", ".yml"):
        data = _parse_yaml(raw_content, config_path)
    else:
        data = _parse_json(raw_content, config_path)

    return _extract_servers(data)


def _parse_json(content: str, path: Path) -> dict[str, Any]:
    """Parse JSON content into a dictionary.

    Args:
        content: Raw JSON string.
        path: Source file path for error messages.

    Returns:
        Parsed dictionary.

    Raises:
        ConfigParseError: On JSON decode errors.
    """
    try:
        return json.loads(content)  # type: ignore[no-any-return]
    except json.JSONDecodeError as e:
        raise ConfigParseError(
            f"Invalid JSON in {path}: {e}"
        ) from e


def _parse_yaml(content: str, path: Path) -> dict[str, Any]:
    """Parse YAML content into a dictionary.

    Args:
        content: Raw YAML string.
        path: Source file path for error messages.

    Returns:
        Parsed dictionary.

    Raises:
        ConfigParseError: On YAML parse errors.
    """
    try:
        result = yaml.safe_load(content)
        if result is None:
            return {}
        if not isinstance(result, dict):
            raise ConfigParseError(f"Expected a mapping at top level in {path}")
        return result
    except yaml.YAMLError as e:
        raise ConfigParseError(f"Invalid YAML in {path}: {e}") from e


def _extract_servers(data: dict[str, Any]) -> list[ServerConfig]:
    """Extract server configurations from a parsed config dictionary.

    Handles multiple schema variants:
    - Claude Desktop / Cursor: {"mcpServers": {...}}
    - Generic: {"servers": {...}} or {"mcp_servers": {...}}
    - Direct map: top-level keys are server names

    Args:
        data: Parsed configuration dictionary.

    Returns:
        List of ServerConfig objects.
    """
    servers_map: Optional[dict[str, Any]] = None

    for key in ("mcpServers", "mcp_servers", "servers", "mcpservers"):
        if key in data and isinstance(data[key], dict):
            servers_map = data[key]
            break

    if servers_map is None:
        # Try treating top-level dict values as server configs
        if data and all(isinstance(v, dict) for v in data.values()):
            servers_map = data
        else:
            return []

    return [
        _parse_server_entry(name, config)
        for name, config in servers_map.items()
        if isinstance(config, dict)
    ]


def _parse_server_entry(name: str, config: dict[str, Any]) -> ServerConfig:
    """Convert a raw server config dict into a ServerConfig model.

    Args:
        name: Server identifier key from the config.
        config: Raw server configuration dictionary.

    Returns:
        Normalized ServerConfig object.
    """
    command: Optional[str] = config.get("command")
    args: list[str] = [str(a) for a in config.get("args", [])]
    env: dict[str, str] = {
        str(k): str(v) for k, v in config.get("env", {}).items()
    }

    # Detect transport type
    transport = str(config.get("transport", "stdio")).lower()
    url: Optional[str] = config.get("url")

    if url:
        if "sse" in str(config.get("transport", "")).lower():
            transport = "sse"
        elif url.startswith("http"):
            transport = "http"

    return ServerConfig(
        name=name,
        command=command,
        args=args,
        env=env,
        transport=transport,
        url=url,
        raw=config,
    )


def parse_config_string(content: str, fmt: str = "json") -> list[ServerConfig]:
    """Parse MCP server configuration from a raw string.

    Useful for testing or scanning config content without a file.

    Args:
        content: Raw configuration string.
        fmt: Format identifier — 'json' or 'yaml'.

    Returns:
        List of parsed ServerConfig objects.

    Raises:
        ConfigParseError: If parsing fails.
        ValueError: If fmt is not 'json' or 'yaml'.
    """
    if fmt == "json":
        data = _parse_json(content, Path("<string>"))
    elif fmt in ("yaml", "yml"):
        data = _parse_yaml(content, Path("<string>"))
    else:
        raise ValueError(f"Unsupported format: {fmt}. Use 'json' or 'yaml'.")

    return _extract_servers(data)
