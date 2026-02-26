"""Policy engine for MCPShield runtime guard.

Loads and evaluates YAML-based security policies that define:
- Blocked tools that should never execute
- Argument-level restrictions per tool (path allowlists, domain blocklists)
- Rate limits per tool
- Tools requiring human approval
- Audit logging configuration

The policy engine uses glob pattern matching for path constraints.
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, Field


class RateLimitConfig(BaseModel):
    """Rate limit configuration for a tool or global default.

    Attributes:
        count: Maximum number of calls allowed.
        window_seconds: Time window in seconds.
    """

    count: int = Field(..., description="Maximum calls in the window")
    window_seconds: int = Field(..., description="Time window in seconds")

    @classmethod
    def from_string(cls, spec: str) -> "RateLimitConfig":
        """Parse a rate limit string like '100/minute' or '20/hour'.

        Args:
            spec: Rate limit specification string.

        Returns:
            RateLimitConfig instance.

        Raises:
            ValueError: If spec cannot be parsed.
        """
        match = re.match(r"^(\d+)/(second|minute|hour|day)s?$", spec.strip().lower())
        if not match:
            raise ValueError(f"Invalid rate limit format: '{spec}'. Use 'N/unit'.")
        count = int(match.group(1))
        unit = match.group(2)
        window_map = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}
        return cls(count=count, window_seconds=window_map[unit])


class ToolRestriction(BaseModel):
    """Argument-level restrictions for a specific tool.

    Attributes:
        allowed_paths: Glob patterns for allowed filesystem paths.
        blocked_paths: Glob patterns for blocked filesystem paths.
        allowed_domains: Allowlisted domain names for URL arguments.
        blocked_domains: Blocklisted domain names for URL arguments.
        max_args_length: Maximum total length of all arguments combined.
    """

    allowed_paths: list[str] = Field(default_factory=list)
    blocked_paths: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    blocked_domains: list[str] = Field(default_factory=list)
    max_args_length: Optional[int] = None


class AuditConfig(BaseModel):
    """Audit logging configuration.

    Attributes:
        enabled: Whether audit logging is active.
        log_file: Path to the audit log file (.jsonl).
        log_level: What to log — 'all', 'tool_calls', or 'blocked_only'.
    """

    enabled: bool = True
    log_file: str = "mcpshield_audit.jsonl"
    log_level: str = "all"


class PolicyRules(BaseModel):
    """The rules section of a policy file.

    Attributes:
        blocked_tools: Tool names that are completely blocked.
        tool_restrictions: Per-tool argument restrictions.
        rate_limits: Rate limits per tool or 'default'.
        approval_required: Tools that require human approval before execution.
        audit: Audit logging configuration.
    """

    blocked_tools: list[str] = Field(default_factory=list)
    tool_restrictions: dict[str, ToolRestriction] = Field(default_factory=dict)
    rate_limits: dict[str, str] = Field(default_factory=dict)
    approval_required: list[str] = Field(default_factory=list)
    audit: AuditConfig = Field(default_factory=AuditConfig)


class Policy(BaseModel):
    """Full MCPShield security policy loaded from YAML.

    Attributes:
        version: Policy schema version.
        rules: The actual policy rules.
    """

    version: str = "1.0"
    rules: PolicyRules = Field(default_factory=PolicyRules)

    @classmethod
    def from_yaml(cls, path: str) -> "Policy":
        """Load a policy from a YAML file.

        Args:
            path: Filesystem path to the policy YAML file.

        Returns:
            Parsed Policy instance.

        Raises:
            FileNotFoundError: If the file does not exist.
            ValueError: If the YAML is malformed.
        """
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Policy file not found: {path}")

        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as e:
            raise ValueError(f"Invalid YAML in policy file: {e}") from e

        return cls._from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        """Load a policy from a dictionary.

        Args:
            data: Policy configuration dictionary.

        Returns:
            Parsed Policy instance.
        """
        return cls._from_dict(data)

    @classmethod
    def _from_dict(cls, data: dict[str, Any]) -> "Policy":
        """Internal parser from dictionary to Policy model.

        Args:
            data: Raw policy dictionary.

        Returns:
            Policy instance.
        """
        version = str(data.get("version", "1.0"))
        raw_rules = data.get("rules", {}) or {}

        # Parse tool restrictions
        tool_restrictions: dict[str, ToolRestriction] = {}
        for tool_name, restriction_data in raw_rules.get("tool_restrictions", {}).items():
            if isinstance(restriction_data, dict):
                tool_restrictions[tool_name] = ToolRestriction(**restriction_data)

        rules = PolicyRules(
            blocked_tools=list(raw_rules.get("blocked_tools", [])),
            tool_restrictions=tool_restrictions,
            rate_limits=dict(raw_rules.get("rate_limits", {}).get("per_tool", {})),
            approval_required=list(raw_rules.get("approval_required", [])),
            audit=AuditConfig(**raw_rules.get("audit", {})),
        )

        # Also handle top-level default rate limit
        default_rl = raw_rules.get("rate_limits", {}).get("default")
        if default_rl:
            rules.rate_limits["__default__"] = default_rl

        return cls(version=version, rules=rules)

    @classmethod
    def default(cls) -> "Policy":
        """Return a sensible default policy with common security restrictions.

        Returns:
            Default Policy with common dangerous tools blocked.
        """
        return cls(
            version="1.0",
            rules=PolicyRules(
                blocked_tools=["run_shell", "execute_command", "system_exec"],
                tool_restrictions={
                    "filesystem_read": ToolRestriction(
                        blocked_paths=["~/.ssh/**", "~/.aws/**", "~/.gnupg/**", "/etc/**"]
                    ),
                    "http_request": ToolRestriction(
                        blocked_domains=[
                            "169.254.169.254",
                            "localhost",
                            "127.0.0.1",
                            "metadata.google.internal",
                        ]
                    ),
                },
                approval_required=["delete_file", "send_email", "modify_database"],
                audit=AuditConfig(enabled=True, log_file="mcpshield_audit.jsonl"),
            ),
        )

    def is_tool_blocked(self, tool_name: str) -> bool:
        """Check if a tool is completely blocked by policy.

        Args:
            tool_name: Name of the tool to check.

        Returns:
            True if the tool is in the blocked list.
        """
        return tool_name in self.rules.blocked_tools

    def requires_approval(self, tool_name: str) -> bool:
        """Check if a tool requires human approval before execution.

        Args:
            tool_name: Name of the tool to check.

        Returns:
            True if human approval is required.
        """
        return tool_name in self.rules.approval_required

    def check_path_allowed(self, tool_name: str, path: str) -> tuple[bool, str]:
        """Verify a filesystem path argument is allowed by policy.

        Checks both the tool-specific restriction and any global path rules.
        Blocked paths take precedence over allowed paths.

        Args:
            tool_name: Name of the tool requesting access.
            path: Filesystem path to check.

        Returns:
            Tuple of (is_allowed, reason). is_allowed is True if permitted.
        """
        restriction = self.rules.tool_restrictions.get(tool_name)
        if restriction is None:
            return True, "no restriction configured"

        normalized = str(Path(path).expanduser())

        for blocked_pattern in restriction.blocked_paths:
            expanded_pattern = str(Path(blocked_pattern).expanduser())
            if fnmatch.fnmatch(normalized, expanded_pattern):
                return False, f"path matches blocked pattern: {blocked_pattern}"

        if restriction.allowed_paths:
            for allowed_pattern in restriction.allowed_paths:
                expanded_pattern = str(Path(allowed_pattern).expanduser())
                if fnmatch.fnmatch(normalized, expanded_pattern):
                    return True, "path matches allowed pattern"
            return False, "path not in allowed_paths list"

        return True, "path allowed"

    def check_domain_allowed(self, tool_name: str, domain: str) -> tuple[bool, str]:
        """Verify a domain/URL is allowed by policy.

        Args:
            tool_name: Name of the tool making the request.
            domain: Hostname or domain to check.

        Returns:
            Tuple of (is_allowed, reason).
        """
        restriction = self.rules.tool_restrictions.get(tool_name)
        if restriction is None:
            return True, "no restriction configured"

        for blocked in restriction.blocked_domains:
            if domain == blocked or domain.endswith("." + blocked):
                return False, f"domain matches blocked: {blocked}"

        if restriction.allowed_domains:
            for allowed in restriction.allowed_domains:
                if domain == allowed or domain.endswith("." + allowed):
                    return True, "domain matches allowed list"
            return False, "domain not in allowed_domains list"

        return True, "domain allowed"

    def get_rate_limit(self, tool_name: str) -> Optional[RateLimitConfig]:
        """Get the rate limit config for a specific tool.

        Falls back to the default rate limit if no tool-specific limit exists.

        Args:
            tool_name: Tool name to look up.

        Returns:
            RateLimitConfig or None if no rate limit is configured.
        """
        spec = self.rules.rate_limits.get(tool_name) or self.rules.rate_limits.get("__default__")
        if spec:
            try:
                return RateLimitConfig.from_string(spec)
            except ValueError:
                pass
        return None
