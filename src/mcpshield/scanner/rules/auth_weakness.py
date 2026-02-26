"""MCPS-005: Insufficient Authentication for MCP servers.

Maps to OWASP MCP05 / MCP07 — Insufficient Authentication.

Detects MCP server configurations that expose HTTP or SSE transport
endpoints without proper authentication, TLS, or access controls.
Unauthenticated MCP servers accessible on public interfaces can be
exploited by any process on the same network to execute tool calls
with the server's full privileges.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from mcpshield.scanner.finding import Finding
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.severity import Severity

if TYPE_CHECKING:
    from mcpshield.scanner.finding import ServerConfig


# URL patterns that indicate non-TLS HTTP transport
INSECURE_HTTP_PATTERN = re.compile(r"^http://", re.IGNORECASE)

# Patterns indicating binding to all interfaces
ALL_INTERFACE_PATTERNS: list[str] = [
    "0.0.0.0",
    "::0",
    "::",
]

# Environment variable names that suggest auth is configured
AUTH_ENV_HINTS: list[str] = [
    "api_key",
    "apikey",
    "auth_token",
    "bearer_token",
    "secret_key",
    "webhook_secret",
    "access_token",
    "oauth_token",
    "jwt_secret",
    "shared_secret",
    "auth_password",
]

# Config keys that suggest auth configuration
AUTH_CONFIG_KEYS: list[str] = [
    "auth",
    "authentication",
    "authorization",
    "bearer",
    "token",
    "api_key",
    "oauth",
    "jwt",
    "tls",
    "ssl",
    "https",
]


def _has_auth_configured(server: "ServerConfig") -> bool:
    """Heuristically check if the server has authentication configured.

    Args:
        server: Parsed server configuration.

    Returns:
        True if authentication indicators are present.
    """
    # Check env vars for auth-related names
    for var_name in server.env:
        if any(hint in var_name.lower() for hint in AUTH_ENV_HINTS):
            return True

    # Check raw config for auth-related keys
    raw_str = str(server.raw).lower()
    return any(key in raw_str for key in AUTH_CONFIG_KEYS)


def _is_http_transport(server: "ServerConfig") -> bool:
    """Determine if the server uses HTTP or SSE transport.

    Args:
        server: Parsed server configuration.

    Returns:
        True if the transport appears to be HTTP/SSE.
    """
    if server.transport in ("http", "sse", "streamable_http"):
        return True
    if server.url and (
        server.url.startswith("http://") or server.url.startswith("https://")
    ):
        return True
    # Check raw config for url, transport, or host fields
    raw_str = str(server.raw).lower()
    return "transport" in raw_str and (
        "http" in raw_str or "sse" in raw_str
    )


class AuthWeaknessRule(BaseRule):
    """Detect HTTP/SSE MCP servers lacking authentication or TLS.

    Checks for:
    - HTTP (non-HTTPS) transport URLs
    - Servers bound to 0.0.0.0 (all interfaces)
    - Absence of any authentication configuration for HTTP servers
    - Missing TLS for non-localhost remote connections

    Severity: HIGH

    References:
        - OWASP MCP Top 10: MCP05 — Insufficient Authentication
        - https://modelcontextprotocol.io/specification/draft/basic/security_best_practices
    """

    rule_id = "MCPS-005"
    title = "Missing Authentication on MCP Server"
    owasp_mapping = "MCP05"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Analyze server transport configuration for auth weaknesses.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for authentication weaknesses.
        """
        findings: list[Finding] = []

        # Check for insecure HTTP (non-TLS) transport
        if server.url and INSECURE_HTTP_PATTERN.match(server.url):
            # Only flag for non-localhost URLs
            is_localhost = any(
                x in server.url
                for x in ["localhost", "127.0.0.1", "::1", "0.0.0.0"]
            )
            if not is_localhost:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="MCP Server Using Unencrypted HTTP Transport",
                        description=(
                            f"Server '{server.name}' is configured with an HTTP (non-TLS) "
                            f"transport URL: '{server.url}'. Without TLS, all MCP tool calls, "
                            "arguments, and responses are transmitted in plaintext, making "
                            "them vulnerable to network interception and man-in-the-middle attacks."
                        ),
                        severity=Severity.HIGH,
                        owasp_mcp=self.owasp_mapping,
                        server_name=server.name,
                        location="url",
                        detail=f"Insecure transport: {server.url}",
                        remediation=(
                            "Change the transport URL to HTTPS. Configure TLS certificates "
                            "on the server. For internal services, use a self-signed CA or "
                            "Let's Encrypt. Never transmit MCP tool calls over plaintext HTTP "
                            "in production environments."
                        ),
                        references=[
                            "https://owasp.org/www-project-mcp-top-10/",
                            "https://modelcontextprotocol.io/specification/draft/basic/security_best_practices",
                        ],
                        metadata={"url": server.url},
                    )
                )

        # Check for binding to all interfaces
        raw_str = str(server.raw)
        for interface in ALL_INTERFACE_PATTERNS:
            if interface in raw_str:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="MCP Server Bound to All Network Interfaces",
                        description=(
                            f"Server '{server.name}' appears to be bound to {interface} "
                            "(all network interfaces). This exposes the MCP server to any "
                            "host on the same network, not just localhost. Without strong "
                            "authentication, any network peer can invoke MCP tools."
                        ),
                        severity=Severity.HIGH,
                        owasp_mcp=self.owasp_mapping,
                        server_name=server.name,
                        location="server binding",
                        detail=f"Bound to: {interface}",
                        remediation=(
                            "Bind the MCP server to 127.0.0.1 (localhost only) unless "
                            "remote access is explicitly required. If remote access is "
                            "needed, implement strong authentication (OAuth 2.0, mutual TLS, "
                            "or API key with rate limiting) before exposing the server."
                        ),
                        references=[
                            "https://owasp.org/www-project-mcp-top-10/",
                        ],
                        metadata={"interface": interface},
                    )
                )
                break

        # Check for HTTP transport without any auth indicators
        if _is_http_transport(server) and not _has_auth_configured(server):
            # Avoid duplicate with the HTTP URL finding
            already_flagged = any(
                f.title == "MCP Server Using Unencrypted HTTP Transport"
                for f in findings
            )
            if not already_flagged:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="HTTP Transport MCP Server Without Authentication",
                        description=(
                            f"Server '{server.name}' uses HTTP or SSE transport but no "
                            "authentication configuration was detected. Unauthenticated "
                            "MCP servers allow any client that can reach the endpoint to "
                            "invoke all available tools with the server's full privileges."
                        ),
                        severity=Severity.HIGH,
                        owasp_mcp=self.owasp_mapping,
                        server_name=server.name,
                        location="transport configuration",
                        detail="HTTP transport detected, no auth configuration found",
                        remediation=(
                            "Add authentication to the MCP server. The MCP specification "
                            "recommends OAuth 2.0 with PKCE for remote servers. At minimum, "
                            "require a bearer token or API key header. Validate credentials "
                            "on every request, not just at connection time."
                        ),
                        references=[
                            "https://owasp.org/www-project-mcp-top-10/",
                            "https://modelcontextprotocol.io/specification/draft/basic/security_best_practices",
                        ],
                    )
                )

        return findings
