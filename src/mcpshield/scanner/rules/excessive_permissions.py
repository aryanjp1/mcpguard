"""MCPS-002 and MCPS-006: Excessive Permission Scope detection.

Maps to OWASP MCP03 — Excessive Permission Scope.

MCPS-002: Overly Broad Filesystem Access
  Detects filesystem MCP servers given access to root paths or
  directories containing sensitive credential files.

MCPS-006: Excessive Tool Permissions
  Detects tool definitions with wildcard or admin-level permissions
  that violate the principle of least privilege.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

from mcpshield.scanner.finding import Finding
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.patterns import BROAD_ROOT_PATHS, SENSITIVE_PATHS
from mcpshield.utils.severity import Severity

if TYPE_CHECKING:
    from mcpshield.scanner.finding import ServerConfig

# MCP server packages that handle filesystem access
FILESYSTEM_SERVER_PACKAGES: list[str] = [
    "@modelcontextprotocol/server-filesystem",
    "server-filesystem",
    "mcp-server-filesystem",
    "mcp-filesystem",
    "filesystem",
]

# Permission scope patterns that indicate overly broad access
WILDCARD_PERMISSION_PATTERNS: list[str] = [
    "files:*",
    "db:*",
    "admin:*",
    "read:*",
    "write:*",
    "execute:*",
    "*:*",
    "all",
    "full_access",
    "superuser",
]


def _normalize_path(path: str) -> str:
    """Normalize a path string for comparison.

    Expands ~ and resolves the path without requiring it to exist.

    Args:
        path: Raw path string from config.

    Returns:
        Normalized absolute path string.
    """
    expanded = os.path.expanduser(path)
    try:
        return str(Path(expanded).resolve())
    except (OSError, ValueError):
        return expanded


def _is_broad_path(path: str) -> bool:
    """Check if a path grants overly broad filesystem access.

    Args:
        path: Path string from MCP server args.

    Returns:
        True if the path is a root or near-root directory.
    """
    norm = _normalize_path(path)
    for broad in BROAD_ROOT_PATHS:
        broad_norm = _normalize_path(broad)
        if norm == broad_norm or norm.startswith(broad_norm + os.sep):
            # Allow /tmp/specific_dir but flag /tmp itself
            if norm == broad_norm:
                return True
    # Check if path is a drive root or root itself
    p = Path(norm)
    if p.parent == p:  # root of filesystem
        return True
    return False


def _is_sensitive_path(path: str) -> tuple[bool, str]:
    """Check if a path leads to a known sensitive directory.

    Args:
        path: Path string to check.

    Returns:
        Tuple of (is_sensitive, sensitive_path_matched).
    """
    norm = _normalize_path(path)
    for sensitive in SENSITIVE_PATHS:
        sensitive_norm = _normalize_path(sensitive)
        if norm == sensitive_norm or norm.startswith(sensitive_norm + os.sep):
            return True, sensitive
        # Check if the given path is a parent of a sensitive path
        if sensitive_norm.startswith(norm + os.sep):
            return True, sensitive
    return False, ""


def _is_filesystem_server(server: "ServerConfig") -> bool:
    """Determine if a server config represents a filesystem MCP server.

    Args:
        server: Parsed server configuration.

    Returns:
        True if this looks like a filesystem server.
    """
    all_args = " ".join(server.args).lower()
    for pkg in FILESYSTEM_SERVER_PACKAGES:
        if pkg.lower() in all_args:
            return True
    server_name_lower = server.name.lower()
    return "filesystem" in server_name_lower or "files" in server_name_lower


class FilesystemAccessRule(BaseRule):
    """Detect overly broad filesystem access in MCP server configurations.

    Filesystem MCP servers allow LLM agents to read and write files on
    the host system. Granting access to root paths or directories
    containing credentials gives any prompt-injectable tool the ability
    to exfiltrate SSH keys, AWS credentials, and other sensitive files.

    Severity: HIGH

    References:
        - OWASP MCP Top 10: MCP03 — Excessive Permission Scope
        - https://owasp.org/www-project-mcp-top-10/
    """

    rule_id = "MCPS-002"
    title = "Overly Broad Filesystem Access"
    owasp_mapping = "MCP03"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Analyze server args for broad or sensitive path access.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for each problematic path detected.
        """
        findings: list[Finding] = []

        if not _is_filesystem_server(server) and not server.args:
            return findings

        for i, arg in enumerate(server.args):
            # Skip non-path arguments (flags starting with -)
            if arg.startswith("-"):
                continue
            # Skip package names in npx invocations
            if arg.startswith("@") or arg.endswith(".js") or arg.endswith(".ts"):
                continue
            # Only check arguments that look like paths
            if not (arg.startswith("/") or arg.startswith("~") or arg.startswith(".")):
                continue

            if _is_broad_path(arg):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=(
                            f"The filesystem MCP server '{server.name}' has been granted "
                            f"access to a broad root path: '{arg}'. This gives any LLM agent "
                            "using this server unrestricted read/write access to a large "
                            "portion of the filesystem, including configuration files, "
                            "application data, and potentially credentials."
                        ),
                        severity=Severity.HIGH,
                        owasp_mcp=self.owasp_mapping,
                        server_name=server.name,
                        location=f"args[{i}]",
                        detail=f"Broad path granted: {arg}",
                        remediation=(
                            "Restrict filesystem access to the minimum required directories. "
                            "Instead of '/Users/username' or '/', specify the exact project "
                            "directory such as '/Users/username/project/data'. Apply the "
                            "principle of least privilege — the agent only needs access to "
                            "the specific files relevant to its task."
                        ),
                        references=[
                            "https://owasp.org/www-project-mcp-top-10/",
                            "https://modelcontextprotocol.io/specification/draft/basic/security_best_practices",
                        ],
                        metadata={"path": arg, "arg_index": i},
                    )
                )
                continue

            is_sensitive, matched_sensitive = _is_sensitive_path(arg)
            if is_sensitive:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Sensitive Directory Accessible via Filesystem Server",
                        description=(
                            f"The filesystem MCP server '{server.name}' has access to a path "
                            f"that contains or overlaps with the sensitive directory "
                            f"'{matched_sensitive}'. Access to this directory could expose "
                            "SSH keys, cloud credentials, GPG keys, or other secrets to any "
                            "agent using this server."
                        ),
                        severity=Severity.HIGH,
                        owasp_mcp=self.owasp_mapping,
                        server_name=server.name,
                        location=f"args[{i}]",
                        detail=f"Path '{arg}' provides access to sensitive '{matched_sensitive}'",
                        remediation=(
                            f"Remove or restrict the path '{arg}'. If this path must be "
                            f"accessible, ensure it does not contain or grant access to "
                            f"'{matched_sensitive}'. Consider using a dedicated project "
                            "directory with no credential files inside."
                        ),
                        references=[
                            "https://owasp.org/www-project-mcp-top-10/",
                        ],
                        metadata={"path": arg, "sensitive_path": matched_sensitive},
                    )
                )

        return findings


class ExcessivePermissionsRule(BaseRule):
    """Detect tool-level wildcard or admin permissions in server configs.

    When tool definitions in MCP server configurations specify wildcard
    permission scopes (files:*, db:*, admin:*), they grant the agent
    unrestricted access to those subsystems. This violates least-privilege
    and expands the blast radius of prompt injection attacks.

    Severity: HIGH

    References:
        - OWASP MCP Top 10: MCP03 — Excessive Permission Scope
    """

    rule_id = "MCPS-006"
    title = "Excessive Tool Permission Scope"
    owasp_mapping = "MCP03"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Scan raw server config for wildcard permission definitions.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for overly broad permissions.
        """
        findings: list[Finding] = []
        raw_str = str(server.raw).lower()

        flagged_permissions: list[str] = []
        for perm in WILDCARD_PERMISSION_PATTERNS:
            if perm.lower() in raw_str:
                flagged_permissions.append(perm)

        if flagged_permissions:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        f"Server '{server.name}' configuration contains wildcard or "
                        "admin-level permission scopes. These broad permissions give the "
                        "MCP server and any agent using it unrestricted access to the "
                        "underlying systems, violating least privilege."
                    ),
                    severity=Severity.HIGH,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server.name,
                    location="tool permissions",
                    detail=f"Flagged permissions: {', '.join(flagged_permissions)}",
                    remediation=(
                        "Replace wildcard permissions with the minimum specific scopes "
                        "required. For example, use 'files:read:/data' instead of 'files:*'. "
                        "Audit each tool's permission requirements and apply the narrowest "
                        "scope that allows the intended functionality."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                    ],
                    metadata={"flagged_permissions": flagged_permissions},
                )
            )

        return findings
