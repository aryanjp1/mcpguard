"""Structured audit logger for MCP tool call events.

Writes JSON Lines (.jsonl) format audit logs with timestamps, tool names,
arguments (with secrets redacted), outcomes, and caller context.

Each log entry is a complete JSON object on a single line for easy
streaming, parsing, and ingestion into log management systems.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional


class AuditEventType(str, Enum):
    """Types of events that can be logged."""

    TOOL_CALL = "tool_call"
    TOOL_BLOCKED = "tool_blocked"
    TOOL_APPROVED = "tool_approved"
    TOOL_DENIED = "tool_denied"
    RATE_LIMITED = "rate_limited"
    POLICY_VIOLATION = "policy_violation"
    SCAN_STARTED = "scan_started"
    SCAN_COMPLETED = "scan_completed"


class AuditEntry(dict):
    """A single audit log entry.

    Extends dict so it can be directly JSON-serialized.
    """


def _redact_secrets(data: Any, depth: int = 0) -> Any:
    """Recursively redact potential secrets from argument data.

    Replaces values of keys containing secret-like names with [REDACTED].
    Limits recursion depth to prevent stack overflow on deeply nested data.

    Args:
        data: Data structure to redact.
        depth: Current recursion depth.

    Returns:
        Data structure with secrets replaced.
    """
    if depth > 10:
        return data

    SECRET_KEY_HINTS = {
        "token", "secret", "password", "passwd", "key", "credential",
        "auth", "bearer", "api_key", "apikey", "private", "cert",
    }

    if isinstance(data, dict):
        return {
            k: "[REDACTED]"
            if any(hint in k.lower() for hint in SECRET_KEY_HINTS)
            else _redact_secrets(v, depth + 1)
            for k, v in data.items()
        }
    elif isinstance(data, list):
        return [_redact_secrets(item, depth + 1) for item in data]
    return data


class AuditLogger:
    """Thread-safe JSON Lines audit logger for MCP tool call events.

    Writes one JSON object per line to a .jsonl file. Thread-safe via
    an internal lock, safe for use in async applications.

    Args:
        log_file: Path to the output .jsonl file.
        log_level: Controls what gets logged.
                   'all' — log everything including successful calls.
                   'tool_calls' — log all tool calls but not scans.
                   'blocked_only' — log only blocked/denied events.
        redact_args: Whether to redact secret-like values from arguments.

    Example:
        logger = AuditLogger("mcpshield_audit.jsonl")
        logger.log_tool_call("filesystem_read", {"path": "/data/file.txt"})
    """

    def __init__(
        self,
        log_file: str = "mcpshield_audit.jsonl",
        log_level: str = "all",
        redact_args: bool = True,
    ) -> None:
        self._path = Path(log_file)
        self._level = log_level.lower()
        self._redact = redact_args
        self._lock = threading.Lock()

    def log_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        result: Optional[Any] = None,
        session_id: Optional[str] = None,
    ) -> None:
        """Log a successful tool invocation.

        Args:
            tool_name: Name of the MCP tool that was called.
            arguments: Arguments passed to the tool.
            result: Optional result returned by the tool.
            session_id: Optional session identifier for correlation.
        """
        if self._level == "blocked_only":
            return

        self._write_entry(AuditEntry({
            "event": AuditEventType.TOOL_CALL.value,
            "timestamp": _now(),
            "tool": tool_name,
            "arguments": self._maybe_redact(arguments),
            "session_id": session_id,
            "result_type": type(result).__name__ if result is not None else None,
        }))

    def log_blocked(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        reason: str,
        session_id: Optional[str] = None,
    ) -> None:
        """Log a blocked tool call.

        Args:
            tool_name: Name of the blocked tool.
            arguments: Arguments that were passed.
            reason: Reason the call was blocked.
            session_id: Optional session identifier.
        """
        self._write_entry(AuditEntry({
            "event": AuditEventType.TOOL_BLOCKED.value,
            "timestamp": _now(),
            "tool": tool_name,
            "arguments": self._maybe_redact(arguments),
            "reason": reason,
            "session_id": session_id,
        }))

    def log_rate_limited(
        self,
        tool_name: str,
        session_id: Optional[str] = None,
    ) -> None:
        """Log a rate-limited tool call.

        Args:
            tool_name: Name of the rate-limited tool.
            session_id: Optional session identifier.
        """
        self._write_entry(AuditEntry({
            "event": AuditEventType.RATE_LIMITED.value,
            "timestamp": _now(),
            "tool": tool_name,
            "session_id": session_id,
        }))

    def log_policy_violation(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        violation: str,
        session_id: Optional[str] = None,
    ) -> None:
        """Log a policy violation event.

        Args:
            tool_name: Name of the tool that triggered a violation.
            arguments: Arguments that caused the violation.
            violation: Description of the policy violation.
            session_id: Optional session identifier.
        """
        self._write_entry(AuditEntry({
            "event": AuditEventType.POLICY_VIOLATION.value,
            "timestamp": _now(),
            "tool": tool_name,
            "arguments": self._maybe_redact(arguments),
            "violation": violation,
            "session_id": session_id,
        }))

    def log_raw(self, event: dict[str, Any]) -> None:
        """Write a raw event dictionary to the audit log.

        Args:
            event: Arbitrary event dictionary to log.
        """
        self._write_entry(AuditEntry(event))

    def _maybe_redact(self, data: dict[str, Any]) -> dict[str, Any]:
        """Conditionally redact secret values from a dictionary.

        Args:
            data: Data to potentially redact.

        Returns:
            Redacted or original data depending on configuration.
        """
        if self._redact:
            result = _redact_secrets(data)
            if isinstance(result, dict):
                return result
            return data
        return data

    def _write_entry(self, entry: AuditEntry) -> None:
        """Write a single entry to the log file atomically.

        Uses a threading lock to ensure entries are written completely
        even under concurrent access.

        Args:
            entry: Audit entry to write.
        """
        line = json.dumps(entry, default=str) + "\n"
        with self._lock:
            try:
                with open(self._path, "a", encoding="utf-8") as f:
                    f.write(line)
            except OSError:
                # Log write failures should not crash the application
                pass


def _now() -> str:
    """Return the current UTC time as an ISO 8601 string.

    Returns:
        ISO 8601 timestamp string.
    """
    return datetime.now(timezone.utc).isoformat()
