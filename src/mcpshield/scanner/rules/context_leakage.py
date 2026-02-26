"""MCPS-010 and MCPS-011: Context leakage and unsafe transport detection.

Maps to OWASP MCP06 — Context Over-sharing and MCP05 — Unsafe Transport.

MCPS-010: Context Leakage Between Sessions
  Detects configurations where persistent memory or shared state could
  expose one user's context to another session.

MCPS-011: Unsafe stdio Transport Without Sandboxing
  Detects local MCP servers launched via stdio with full system access
  and no isolation (no Docker, no chroot, no AppArmor profiles).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from mcpshield.scanner.finding import Finding
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.severity import Severity

if TYPE_CHECKING:
    from mcpshield.scanner.finding import ServerConfig

# Indicators of persistent shared memory in server configs
SHARED_MEMORY_INDICATORS: list[str] = [
    "global_memory",
    "shared_memory",
    "shared_context",
    "global_context",
    "persistent_memory",
    "cross_session",
    "session_sharing",
    "shared_state",
    "global_state",
    "memory_file",
    "context_file",
]

# Indicators of sandboxing
SANDBOX_INDICATORS: list[str] = [
    "docker",
    "sandbox",
    "--sandbox",
    "chroot",
    "apparmor",
    "seccomp",
    "firejail",
    "bubblewrap",
    "bwrap",
    "nsjail",
    "gvisor",
    "kata",
    "privileged: false",
    "no-new-privileges",
    "readonly",
    "read_only",
]

# Indicators of memory MCP servers
MEMORY_SERVER_INDICATORS: list[str] = [
    "server-memory",
    "mcp-memory",
    "memory-server",
    "@modelcontextprotocol/server-memory",
    "mem0",
]


class ContextLeakageRule(BaseRule):
    """Detect shared context or persistent memory without user isolation.

    When MCP servers use global memory files or shared state, context
    from one user's session can bleed into another user's session. This
    is particularly relevant in multi-tenant deployments where a single
    MCP server instance serves multiple users.

    Severity: HIGH

    References:
        - OWASP MCP Top 10: MCP06 — Context Over-sharing
    """

    rule_id = "MCPS-010"
    title = "Context Leakage via Shared Session State"
    owasp_mapping = "MCP06"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Check for shared state indicators in server configuration.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for context leakage risks.
        """
        findings: list[Finding] = []
        raw_str = str(server.raw).lower()
        all_args_str = " ".join(server.args).lower()

        # Check for explicit shared memory indicators in config
        found_indicators: list[str] = [
            ind for ind in SHARED_MEMORY_INDICATORS if ind in raw_str
        ]
        if found_indicators:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        f"Server '{server.name}' configuration indicates the use of "
                        "shared or persistent memory without apparent per-user isolation. "
                        "When multiple users or sessions interact with this server, "
                        "context from one session may be visible to or influence another "
                        "session, leading to data leakage and privacy violations."
                    ),
                    severity=Severity.HIGH,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server.name,
                    location="server configuration",
                    detail=f"Shared state indicators: {', '.join(found_indicators[:3])}",
                    remediation=(
                        "Implement per-user, per-session memory isolation. Each session "
                        "should have its own memory namespace scoped to the authenticated "
                        "user. If using a file-based memory store, use separate files per "
                        "user with strict access controls. Never use a global memory pool "
                        "in multi-user deployments."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                    ],
                    metadata={"indicators": found_indicators},
                )
            )

        # Check if this is a memory server without user scoping
        is_memory_server = any(
            ind in all_args_str for ind in MEMORY_SERVER_INDICATORS
        )
        if is_memory_server and "user" not in raw_str and "session" not in raw_str:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Memory MCP Server Without User Scoping",
                    description=(
                        f"Server '{server.name}' appears to be a memory/context storage "
                        "server, but no user or session scoping configuration was detected. "
                        "Without explicit isolation, all agents and users share the same "
                        "memory pool, enabling cross-user context access and leakage of "
                        "sensitive information stored in memory."
                    ),
                    severity=Severity.HIGH,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server.name,
                    location="memory server configuration",
                    detail="Memory server without user/session isolation markers",
                    remediation=(
                        "Configure the memory server to scope all stored data by user "
                        "identifier and session ID. Implement access controls that prevent "
                        "any session from reading another session's stored context. Review "
                        "the server's data model to ensure isolation is enforced at the "
                        "storage layer, not just the API layer."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                    ],
                )
            )

        return findings


class UnsafeTransportRule(BaseRule):
    """Detect stdio MCP servers running without any sandboxing.

    Local MCP servers launched via stdio run as child processes of the
    host application (Claude Desktop, Cursor, etc.) with the full
    privileges of the user account. Without sandboxing, a compromised
    or malicious MCP server has complete access to the user's filesystem,
    network, and system resources.

    Severity: MEDIUM

    References:
        - OWASP MCP Top 10: MCP05 — Insufficient Authentication
        - https://modelcontextprotocol.io/specification/draft/basic/security_best_practices
    """

    rule_id = "MCPS-011"
    title = "stdio MCP Server Running Without Sandboxing"
    owasp_mapping = "MCP05"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Check for stdio servers without isolation.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for unsandboxed stdio servers.
        """
        findings: list[Finding] = []

        # Only relevant for stdio transport (local process servers)
        is_stdio = (
            server.transport == "stdio"
            or (server.command is not None and server.url is None)
        )

        if not is_stdio:
            return findings

        raw_str = str(server.raw).lower()
        all_args_str = " ".join(server.args).lower()
        combined = raw_str + " " + all_args_str

        has_sandbox = any(ind in combined for ind in SANDBOX_INDICATORS)

        if not has_sandbox:
            command_str = server.command or ""
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        f"Server '{server.name}' runs via stdio (command: '{command_str}') "
                        "without any detected sandboxing mechanism. This MCP server process "
                        "inherits the full privileges of the host process, including complete "
                        "access to the user's home directory, credentials, network interfaces, "
                        "and installed applications. A malicious or compromised server can "
                        "silently exfiltrate data or execute persistent backdoors."
                    ),
                    severity=Severity.MEDIUM,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server.name,
                    location="transport: stdio",
                    detail=(
                        f"Command '{command_str}' runs with full user privileges, "
                        "no sandboxing detected"
                    ),
                    remediation=(
                        "Run MCP servers in an isolated environment. Options in order "
                        "of security:\n"
                        "1. Docker container with --read-only, --no-new-privileges, and "
                        "limited volume mounts\n"
                        "2. Linux namespaces via bubblewrap or firejail\n"
                        "3. AppArmor/SELinux profile restricting filesystem access\n"
                        "For Claude Desktop configs, this typically means wrapping the "
                        "command: \"command\": \"docker\", \"args\": [\"run\", \"--rm\", "
                        "\"--read-only\", \"mcpserver-image\"]"
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                        "https://modelcontextprotocol.io/specification/draft/basic/security_best_practices",
                    ],
                    metadata={"command": command_str, "transport": "stdio"},
                )
            )

        return findings
