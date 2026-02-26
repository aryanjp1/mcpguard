"""MCPS-009: Insufficient Logging and Monitoring.

Maps to OWASP MCP09 — Insufficient Logging & Monitoring.

Detects MCP server configurations that lack audit logging, making
it impossible to detect and investigate security incidents, track
tool invocations, or identify anomalous behavior after the fact.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from mcpshield.scanner.finding import Finding
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.severity import Severity

if TYPE_CHECKING:
    from mcpshield.scanner.finding import ServerConfig

# Indicators of logging configuration
LOGGING_INDICATORS: list[str] = [
    "log",
    "logging",
    "audit",
    "log_file",
    "log_level",
    "logfile",
    "log_path",
    "log_dir",
    "access_log",
    "audit_log",
    "jsonl",
    "structured_log",
    "enable_logging",
    "log_requests",
    "verbosity",
    "--log",
    "--verbose",
    "-v",
]

# Servers known to have built-in logging that can be enabled
LOGGABLE_PACKAGES: list[str] = [
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-sqlite",
    "mcp-remote",
]


class LoggingGapsRule(BaseRule):
    """Detect absence of audit logging configuration in MCP servers.

    Without logging, it is impossible to:
    - Detect prompt injection attacks after they occur
    - Audit which tools were called with what arguments
    - Investigate data exfiltration incidents
    - Meet compliance requirements for data access logging

    Severity: LOW

    References:
        - OWASP MCP Top 10: MCP09 — Insufficient Logging & Monitoring
        - OWASP Top 10 A09:2021 - Security Logging and Monitoring Failures
    """

    rule_id = "MCPS-009"
    title = "Missing Audit Logging Configuration"
    owasp_mapping = "MCP09"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Check for logging configuration in server setup.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for missing logging.
        """
        findings: list[Finding] = []

        raw_str = str(server.raw).lower()
        all_args_str = " ".join(server.args).lower()
        env_str = " ".join(f"{k}={v}" for k, v in server.env.items()).lower()
        combined = raw_str + " " + all_args_str + " " + env_str

        has_logging = any(ind in combined for ind in LOGGING_INDICATORS)

        if not has_logging:
            all_args = " ".join(server.args)
            is_loggable = any(pkg in all_args for pkg in LOGGABLE_PACKAGES)

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        f"Server '{server.name}' has no logging or audit trail "
                        "configuration detected. Without structured logging of tool "
                        "invocations, it is impossible to detect misuse, investigate "
                        "security incidents, or audit compliance after the fact. "
                        "MCP tool calls can read files, query databases, send network "
                        "requests, and execute code — all of which require audit trails."
                    ),
                    severity=Severity.LOW,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server.name,
                    location="server configuration",
                    detail="No logging/audit configuration found in server config",
                    remediation=(
                        "Enable structured audit logging for this MCP server. "
                        "At minimum, log: tool name, arguments (redacted for secrets), "
                        "caller identity, timestamp, and result status. Use JSON Lines "
                        "format for easy parsing. Consider using MCPShield's built-in "
                        "audit_logger as a wrapper around your server. Store logs in "
                        "a write-once location and set a retention policy."
                        + (
                            f" Check '{server.name}' documentation for --log or "
                            f"LOG_LEVEL environment variable options."
                            if is_loggable else ""
                        )
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                        "https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/",
                    ],
                    metadata={"server_name": server.name},
                )
            )

        return findings


class SsrfExposureRule(BaseRule):
    """Stub rule — kept for import compatibility.

    Full SSRF detection is in prompt_injection.py as SSRFExposureRule.
    This module only contains LoggingGapsRule.
    """

    rule_id = "MCPS-009-dup"
    title = ""
    owasp_mapping = "MCP09"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """No-op stub.

        Args:
            server: Parsed server configuration.

        Returns:
            Empty list.
        """
        return []
