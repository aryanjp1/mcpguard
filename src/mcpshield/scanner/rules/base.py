"""Abstract base class for all MCPShield security rules."""

from __future__ import annotations

import abc
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mcpshield.scanner.finding import Finding, ServerConfig


class BaseRule(abc.ABC):
    """Abstract base class that all security rules must implement.

    Each rule represents a single security check category. Rules are
    instantiated once and called against each server configuration entry
    during a scan.

    Subclasses must define the class-level attributes and implement
    the check() method.
    """

    #: Unique rule identifier, e.g. MCPS-001
    rule_id: str = ""

    #: Short human-readable rule title
    title: str = ""

    #: OWASP MCP Top 10 category mapping, e.g. "MCP01"
    owasp_mapping: str = ""

    def check(self, server: "ServerConfig") -> list["Finding"]:
        """Run this rule against a single server configuration.

        Args:
            server: Parsed server configuration to evaluate.

        Returns:
            List of Finding objects. Empty list means no issues detected.
        """
        raise NotImplementedError

    def check_global(self, servers: list["ServerConfig"]) -> list["Finding"]:
        """Run this rule across all server configurations collectively.

        Override this method for rules that require cross-server analysis,
        such as detecting shared context or conflicting configurations.
        By default, delegates to per-server check().

        Args:
            servers: All parsed server configurations from the config file.

        Returns:
            List of Finding objects across all servers.
        """
        findings: list["Finding"] = []
        for server in servers:
            findings.extend(self.check(server))
        return findings
