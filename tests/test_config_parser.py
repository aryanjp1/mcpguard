"""Tests for the MCP config file parser."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcpshield.scanner.config_parser import (
    ConfigParseError,
    parse_config_file,
    parse_config_string,
)
from mcpshield.scanner.finding import ServerConfig


def test_parse_claude_desktop_config(claude_desktop_config_path: Path) -> None:
    servers = parse_config_file(claude_desktop_config_path)
    assert len(servers) == 2
    names = {s.name for s in servers}
    assert "filesystem" in names
    assert "github" in names


def test_parse_cursor_config(cursor_config_path: Path) -> None:
    servers = parse_config_file(cursor_config_path)
    assert len(servers) == 1
    assert servers[0].name == "my-server"


def test_server_has_correct_command(claude_desktop_config_path: Path) -> None:
    servers = parse_config_file(claude_desktop_config_path)
    github = next(s for s in servers if s.name == "github")
    assert github.command == "npx"
    assert "-y" in github.args


def test_server_has_correct_env(claude_desktop_config_path: Path) -> None:
    servers = parse_config_file(claude_desktop_config_path)
    github = next(s for s in servers if s.name == "github")
    assert "GITHUB_PERSONAL_ACCESS_TOKEN" in github.env


def test_parse_json_string() -> None:
    config = json.dumps({
        "mcpServers": {
            "test": {
                "command": "node",
                "args": ["server.js"],
                "env": {"TOKEN": "abc123"},
            }
        }
    })
    servers = parse_config_string(config, "json")
    assert len(servers) == 1
    assert servers[0].name == "test"
    assert servers[0].command == "node"


def test_parse_yaml_string() -> None:
    yaml_config = """
mcpServers:
  yaml-server:
    command: python
    args:
      - server.py
    env:
      KEY: value
"""
    servers = parse_config_string(yaml_config, "yaml")
    assert len(servers) == 1
    assert servers[0].name == "yaml-server"
    assert servers[0].command == "python"


def test_parse_invalid_json_raises() -> None:
    with pytest.raises(ConfigParseError):
        parse_config_string("{ not valid json }", "json")


def test_parse_empty_config() -> None:
    servers = parse_config_string("{}", "json")
    assert servers == []


def test_parse_unsupported_format_raises() -> None:
    with pytest.raises(ValueError, match="Unsupported format"):
        parse_config_string("{}", "toml")


def test_file_not_found_raises() -> None:
    with pytest.raises(FileNotFoundError):
        parse_config_file(Path("/nonexistent/config.json"))


def test_parse_http_transport() -> None:
    config = json.dumps({
        "mcpServers": {
            "remote": {
                "transport": "http",
                "url": "https://api.example.com/mcp",
            }
        }
    })
    servers = parse_config_string(config)
    assert servers[0].transport == "http"
    assert servers[0].url == "https://api.example.com/mcp"


def test_parse_args_as_list() -> None:
    config = json.dumps({
        "mcpServers": {
            "test": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github", "--port", "8080"],
            }
        }
    })
    servers = parse_config_string(config)
    assert len(servers[0].args) == 4
