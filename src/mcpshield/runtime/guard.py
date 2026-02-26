"""Runtime guard middleware for MCP tool call interception.

MCPGuard wraps MCP server tool handlers and enforces security policies
at call time. It provides:
- Tool call blocking based on policy rules
- Argument-level path and domain filtering
- Token bucket rate limiting
- Human approval workflow hooks
- Structured audit logging

Usage:
    from mcpshield.runtime import MCPGuard, Policy

    policy = Policy.from_yaml("policy.yaml")
    guard = MCPGuard(policy=policy)

    @guard.protect
    async def handle_tool_call(tool_name: str, arguments: dict) -> dict:
        # Your MCP server logic here
        ...
"""

from __future__ import annotations

import asyncio
import functools
import threading
import time
from collections import defaultdict, deque
from typing import Any, Awaitable, Callable, Optional, TypeVar

from mcpshield.runtime.action_filter import ActionFilter
from mcpshield.runtime.audit_logger import AuditLogger
from mcpshield.runtime.policy import Policy, RateLimitConfig


class PolicyViolationError(Exception):
    """Raised when a tool call violates the configured security policy."""


class RateLimitError(Exception):
    """Raised when a tool call exceeds the configured rate limit."""


class ApprovalRequiredError(Exception):
    """Raised when a tool requires human approval before execution."""

    def __init__(self, tool_name: str) -> None:
        super().__init__(
            f"Tool '{tool_name}' requires human approval before execution. "
            "Set an approval_handler on MCPGuard to handle this."
        )
        self.tool_name = tool_name


F = TypeVar("F", bound=Callable[..., Awaitable[Any]])


class _TokenBucket:
    """Thread-safe token bucket for rate limiting.

    Uses a sliding window approach to track calls within a time window.

    Args:
        limit: RateLimitConfig defining count and window.
    """

    def __init__(self, limit: RateLimitConfig) -> None:
        self._count = limit.count
        self._window = limit.window_seconds
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def is_allowed(self) -> bool:
        """Check if a call is allowed under the rate limit.

        Removes expired calls from the window and checks count.

        Returns:
            True if the call is within the rate limit.
        """
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            while self._calls and self._calls[0] < cutoff:
                self._calls.popleft()
            if len(self._calls) >= self._count:
                return False
            self._calls.append(now)
            return True


class MCPGuard:
    """Runtime middleware that intercepts and enforces policy on MCP tool calls.

    Wraps async tool handler functions with the @guard.protect decorator to
    enforce policy rules before the underlying handler is invoked.

    Args:
        policy: Policy instance defining the security rules.
        audit_logger: Optional AuditLogger. Created from policy config if not provided.
        approval_handler: Optional async callable for human approval workflow.
                         Receives (tool_name, arguments) and returns True to approve.
        session_id: Optional session identifier for audit log correlation.

    Example:
        policy = Policy.from_yaml("policy.yaml")
        guard = MCPGuard(policy=policy)

        @guard.protect
        async def call_tool(tool_name: str, arguments: dict) -> dict:
            ...
    """

    def __init__(
        self,
        policy: Optional[Policy] = None,
        audit_logger: Optional[AuditLogger] = None,
        approval_handler: Optional[Callable[[str, dict[str, Any]], Awaitable[bool]]] = None,
        session_id: Optional[str] = None,
    ) -> None:
        self._policy = policy or Policy.default()
        self._filter = ActionFilter(self._policy)
        self._session_id = session_id
        self._approval_handler = approval_handler

        if audit_logger is not None:
            self._logger: Optional[AuditLogger] = audit_logger
        elif self._policy.rules.audit.enabled:
            self._logger = AuditLogger(
                log_file=self._policy.rules.audit.log_file,
                log_level=self._policy.rules.audit.log_level,
            )
        else:
            self._logger = None

        self._rate_buckets: dict[str, _TokenBucket] = defaultdict(
            lambda: _TokenBucket(
                self._policy.get_rate_limit("__default__")
                or RateLimitConfig(count=1000, window_seconds=60)
            )
        )

    def protect(self, func: F) -> F:
        """Decorator that wraps an async tool handler with policy enforcement.

        The wrapped function must accept (tool_name: str, arguments: dict)
        as its first two positional arguments.

        Args:
            func: Async function to protect.

        Returns:
            Wrapped function with policy enforcement.
        """
        @functools.wraps(func)
        async def wrapper(tool_name: str, arguments: dict[str, Any], *args: Any, **kwargs: Any) -> Any:
            await self._enforce(tool_name, arguments)
            result = await func(tool_name, arguments, *args, **kwargs)
            if self._logger:
                self._logger.log_tool_call(tool_name, arguments, result, self._session_id)
            return result

        return wrapper  # type: ignore[return-value]

    async def check(self, tool_name: str, arguments: dict[str, Any]) -> None:
        """Programmatically check whether a tool call would be allowed.

        Useful for pre-validation without wrapping the handler.

        Args:
            tool_name: Tool name to check.
            arguments: Arguments to validate.

        Raises:
            PolicyViolationError: If the call violates policy.
            RateLimitError: If the call exceeds rate limits.
            ApprovalRequiredError: If human approval is required.
        """
        await self._enforce(tool_name, arguments)

    async def _enforce(self, tool_name: str, arguments: dict[str, Any]) -> None:
        """Run all policy checks for a tool call.

        Args:
            tool_name: Tool name being invoked.
            arguments: Arguments for the call.

        Raises:
            PolicyViolationError: If blocked by action filter.
            RateLimitError: If rate limited.
            ApprovalRequiredError: If approval required and no handler.
        """
        # Check rate limit first (cheapest check)
        rate_limit = self._policy.get_rate_limit(tool_name)
        if rate_limit:
            if tool_name not in self._rate_buckets:
                self._rate_buckets[tool_name] = _TokenBucket(rate_limit)
            if not self._rate_buckets[tool_name].is_allowed():
                if self._logger:
                    self._logger.log_rate_limited(tool_name, self._session_id)
                raise RateLimitError(
                    f"Rate limit exceeded for tool '{tool_name}'. "
                    f"Limit: {rate_limit.count}/{rate_limit.window_seconds}s"
                )

        # Check action filter (path/domain/block rules)
        result = self._filter.evaluate(tool_name, arguments)
        if not result.allowed:
            if self._logger:
                self._logger.log_blocked(
                    tool_name, arguments, result.reason, self._session_id
                )
            raise PolicyViolationError(
                f"Tool call blocked: {result.reason}"
            )

        # Check approval requirement
        if self._policy.requires_approval(tool_name):
            if self._approval_handler is not None:
                approved = await self._approval_handler(tool_name, arguments)
                if not approved:
                    if self._logger:
                        self._logger.log_blocked(
                            tool_name, arguments, "human approval denied", self._session_id
                        )
                    raise PolicyViolationError(
                        f"Human approval denied for tool '{tool_name}'"
                    )
                if self._logger:
                    self._logger.log_raw({
                        "event": "tool_approved",
                        "tool": tool_name,
                        "session_id": self._session_id,
                    })
            else:
                raise ApprovalRequiredError(tool_name)

        if self._logger and self._policy.rules.audit.log_level == "tool_calls":
            self._logger.log_raw({
                "event": "tool_pre_call",
                "tool": tool_name,
                "arguments": arguments,
                "session_id": self._session_id,
            })
