"""Action filter for evaluating tool call arguments against policy.

The ActionFilter applies policy-defined restrictions to tool arguments,
checking filesystem paths, domain names, argument lengths, and other
constraints before a tool call is executed.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from mcpshield.runtime.policy import Policy


class ActionFilterResult:
    """Result from an action filter evaluation.

    Attributes:
        allowed: Whether the action is permitted.
        reason: Human-readable explanation of the decision.
        violations: List of specific policy violations found.
    """

    def __init__(self, allowed: bool, reason: str, violations: list[str] | None = None) -> None:
        self.allowed = allowed
        self.reason = reason
        self.violations: list[str] = violations or []

    def __bool__(self) -> bool:
        return self.allowed


class ActionFilter:
    """Evaluates tool call arguments against a loaded policy.

    Checks each argument against the applicable tool restrictions in the
    policy, including path allowlists/blocklists and domain filters.

    Args:
        policy: Loaded Policy instance to evaluate against.
    """

    def __init__(self, policy: Policy) -> None:
        self._policy = policy

    def evaluate(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> ActionFilterResult:
        """Evaluate whether a tool call with given arguments is allowed.

        Checks:
        1. Whether the tool is completely blocked
        2. Path arguments against path restrictions
        3. URL/domain arguments against domain restrictions
        4. Argument total length limits

        Args:
            tool_name: Name of the tool being called.
            arguments: Arguments dictionary for the tool call.

        Returns:
            ActionFilterResult indicating allowed/blocked with reason.
        """
        # Check if tool is completely blocked
        if self._policy.is_tool_blocked(tool_name):
            return ActionFilterResult(
                allowed=False,
                reason=f"Tool '{tool_name}' is blocked by policy",
            )

        violations: list[str] = []

        # Check argument restrictions
        restriction = self._policy.rules.tool_restrictions.get(tool_name)
        if restriction:
            # Check max args length
            if restriction.max_args_length is not None:
                total_length = sum(len(str(v)) for v in arguments.values())
                if total_length > restriction.max_args_length:
                    violations.append(
                        f"Arguments total length {total_length} exceeds "
                        f"limit of {restriction.max_args_length}"
                    )

        # Check individual arguments for path or URL values
        for arg_name, arg_value in arguments.items():
            if not isinstance(arg_value, str):
                continue

            # Check if it looks like a filesystem path
            if _looks_like_path(arg_value):
                allowed, reason = self._policy.check_path_allowed(tool_name, arg_value)
                if not allowed:
                    violations.append(
                        f"Argument '{arg_name}': path blocked — {reason}"
                    )

            # Check if it looks like a URL
            elif _looks_like_url(arg_value):
                domain = _extract_domain(arg_value)
                if domain:
                    allowed, reason = self._policy.check_domain_allowed(tool_name, domain)
                    if not allowed:
                        violations.append(
                            f"Argument '{arg_name}': domain blocked — {reason}"
                        )

        if violations:
            return ActionFilterResult(
                allowed=False,
                reason=f"Policy violations: {'; '.join(violations)}",
                violations=violations,
            )

        return ActionFilterResult(
            allowed=True,
            reason="All checks passed",
        )


def _looks_like_path(value: str) -> bool:
    """Heuristically determine if a string value is a filesystem path.

    Args:
        value: String value to analyze.

    Returns:
        True if the value looks like a path.
    """
    return (
        value.startswith("/")
        or value.startswith("~/")
        or value.startswith("./")
        or value.startswith("../")
        or bool(re.match(r"^[A-Za-z]:\\", value))
    )


def _looks_like_url(value: str) -> bool:
    """Heuristically determine if a string value is a URL.

    Args:
        value: String value to analyze.

    Returns:
        True if the value looks like an HTTP/HTTPS URL.
    """
    return value.startswith("http://") or value.startswith("https://")


def _extract_domain(url: str) -> str | None:
    """Extract the hostname from a URL string.

    Args:
        url: URL string to parse.

    Returns:
        Hostname string or None if parsing fails.
    """
    try:
        parsed = urlparse(url)
        return parsed.hostname or None
    except Exception:
        return None
