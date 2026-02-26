"""Tests for the MCPGuard runtime middleware."""

from __future__ import annotations

import asyncio

import pytest
import pytest_asyncio

from mcpshield.runtime.guard import (
    ApprovalRequiredError,
    MCPGuard,
    PolicyViolationError,
    RateLimitError,
)
from mcpshield.runtime.policy import Policy


@pytest.fixture
def policy() -> Policy:
    return Policy.from_dict({
        "version": "1.0",
        "rules": {
            "blocked_tools": ["run_shell", "execute_command"],
            "tool_restrictions": {
                "read_file": {
                    "allowed_paths": ["/data/**"],
                    "blocked_paths": ["~/.ssh/**"],
                },
                "http_request": {
                    "blocked_domains": ["169.254.169.254", "localhost"],
                },
            },
            "rate_limits": {
                "per_tool": {"limited_tool": "2/minute"},
                "default": "100/minute",
            },
            "approval_required": ["delete_file"],
            "audit": {"enabled": False},
        },
    })


@pytest.fixture
def guard(policy: Policy) -> MCPGuard:
    return MCPGuard(policy=policy)


@pytest.mark.asyncio
async def test_blocked_tool_raises(guard: MCPGuard) -> None:
    with pytest.raises(PolicyViolationError, match="blocked"):
        await guard.check("run_shell", {"command": "ls"})


@pytest.mark.asyncio
async def test_allowed_tool_passes(guard: MCPGuard) -> None:
    # Should not raise
    await guard.check("read_file", {"path": "/data/file.txt"})


@pytest.mark.asyncio
async def test_blocked_path_raises(guard: MCPGuard) -> None:
    with pytest.raises(PolicyViolationError):
        await guard.check("read_file", {"path": "/etc/passwd"})


@pytest.mark.asyncio
async def test_allowed_path_passes(guard: MCPGuard) -> None:
    await guard.check("read_file", {"path": "/data/reports/report.json"})


@pytest.mark.asyncio
async def test_blocked_domain_raises(guard: MCPGuard) -> None:
    with pytest.raises(PolicyViolationError):
        await guard.check("http_request", {"url": "http://169.254.169.254/latest/meta-data/"})


@pytest.mark.asyncio
async def test_allowed_domain_passes(guard: MCPGuard) -> None:
    await guard.check("http_request", {"url": "https://api.github.com/repos"})


@pytest.mark.asyncio
async def test_approval_required_raises_without_handler(guard: MCPGuard) -> None:
    with pytest.raises(ApprovalRequiredError):
        await guard.check("delete_file", {"path": "/data/old.txt"})


@pytest.mark.asyncio
async def test_approval_granted_by_handler(policy: Policy) -> None:
    async def approve(tool_name: str, args: dict) -> bool:
        return True

    guard = MCPGuard(policy=policy, approval_handler=approve)
    # Should not raise
    await guard.check("delete_file", {"path": "/data/old.txt"})


@pytest.mark.asyncio
async def test_approval_denied_by_handler(policy: Policy) -> None:
    async def deny(tool_name: str, args: dict) -> bool:
        return False

    guard = MCPGuard(policy=policy, approval_handler=deny)
    with pytest.raises(PolicyViolationError, match="denied"):
        await guard.check("delete_file", {"path": "/data/old.txt"})


@pytest.mark.asyncio
async def test_rate_limit_exceeded(policy: Policy) -> None:
    guard = MCPGuard(policy=policy)
    # limited_tool has 2/minute limit
    await guard.check("limited_tool", {})
    await guard.check("limited_tool", {})
    with pytest.raises(RateLimitError):
        await guard.check("limited_tool", {})


@pytest.mark.asyncio
async def test_protect_decorator(guard: MCPGuard) -> None:
    @guard.protect
    async def my_tool(tool_name: str, arguments: dict) -> dict:
        return {"result": "ok"}

    result = await my_tool("read_file", {"path": "/data/file.txt"})
    assert result["result"] == "ok"


@pytest.mark.asyncio
async def test_protect_decorator_blocks_tool(guard: MCPGuard) -> None:
    @guard.protect
    async def my_tool(tool_name: str, arguments: dict) -> dict:
        return {"result": "ok"}

    with pytest.raises(PolicyViolationError):
        await my_tool("run_shell", {"command": "ls"})
