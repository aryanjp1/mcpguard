"""Shared test fixtures for MCPShield test suite."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcpshield.scanner.finding import ServerConfig


FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def vulnerable_config_path() -> Path:
    """Return the path to the maximally vulnerable config fixture."""
    return FIXTURES_DIR / "vulnerable_server_config.json"


@pytest.fixture
def secure_config_path() -> Path:
    """Return the path to the secure config fixture."""
    return FIXTURES_DIR / "secure_server_config.json"


@pytest.fixture
def claude_desktop_config_path() -> Path:
    """Return the path to the Claude Desktop config fixture."""
    return FIXTURES_DIR / "claude_desktop_config.json"


@pytest.fixture
def cursor_config_path() -> Path:
    """Return the path to the Cursor MCP config fixture."""
    return FIXTURES_DIR / "cursor_mcp_config.json"


@pytest.fixture
def server_with_secrets() -> ServerConfig:
    """ServerConfig with hardcoded API keys in env."""
    return ServerConfig(
        name="test-server",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-github"],
        env={
            "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",
            "OPENAI_API_KEY": "sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF",
        },
    )


@pytest.fixture
def server_with_env_refs() -> ServerConfig:
    """ServerConfig with environment variable references (not actual secrets)."""
    return ServerConfig(
        name="secure-server",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-github@0.6.2"],
        env={
            "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}",
            "API_KEY": "$MY_API_KEY",
        },
    )


@pytest.fixture
def server_with_broad_path() -> ServerConfig:
    """ServerConfig with filesystem access to root path."""
    return ServerConfig(
        name="filesystem",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem", "/"],
    )


@pytest.fixture
def server_with_scoped_path() -> ServerConfig:
    """ServerConfig with filesystem access to a safe project directory."""
    return ServerConfig(
        name="filesystem",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem@0.7.1", "/home/user/project/data"],
    )


@pytest.fixture
def server_with_shell_injection() -> ServerConfig:
    """ServerConfig using bash -c for shell invocation."""
    return ServerConfig(
        name="shell-server",
        command="bash",
        args=["-c", "node ./server.js"],
    )


@pytest.fixture
def server_with_npx_auto_yes_untrusted() -> ServerConfig:
    """ServerConfig using npx -y with an untrusted package."""
    return ServerConfig(
        name="untrusted",
        command="npx",
        args=["-y", "some-random-mcp-server"],
    )


@pytest.fixture
def server_with_npx_trusted_pinned() -> ServerConfig:
    """ServerConfig using npx with a trusted, pinned package."""
    return ServerConfig(
        name="github",
        command="npx",
        args=["-y", "@modelcontextprotocol/server-github@0.6.2"],
    )


@pytest.fixture
def server_http_no_auth() -> ServerConfig:
    """ServerConfig with HTTP transport and no auth configuration."""
    return ServerConfig(
        name="http-server",
        transport="http",
        url="http://api.example.com:8080/mcp",
    )


@pytest.fixture
def server_https_with_auth() -> ServerConfig:
    """ServerConfig with HTTPS transport and auth token."""
    return ServerConfig(
        name="secure-http",
        transport="http",
        url="https://api.example.com:8080/mcp",
        env={"API_KEY": "${SECURE_TOKEN}"},
    )


@pytest.fixture
def server_with_vulnerable_package() -> ServerConfig:
    """ServerConfig using a known-vulnerable package (mcp-remote < 0.1.8)."""
    return ServerConfig(
        name="remote",
        command="npx",
        args=["-y", "mcp-remote@0.1.5", "http://example.com/mcp"],
    )
