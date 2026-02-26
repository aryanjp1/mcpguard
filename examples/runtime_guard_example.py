"""Example: Using MCPGuard to protect MCP tool handlers at runtime."""

import asyncio

from mcpshield.runtime import MCPGuard, Policy, PolicyViolationError


async def main() -> None:
    # Load policy
    policy = Policy.from_yaml("examples/sample_policy.yaml")

    # Create guard
    guard = MCPGuard(policy=policy)

    # Protect a tool handler with the @guard.protect decorator
    @guard.protect
    async def handle_tool_call(tool_name: str, arguments: dict) -> dict:
        print(f"Executing tool: {tool_name} with args: {arguments}")
        return {"status": "ok", "tool": tool_name}

    # This will succeed — path is in allowed_paths
    result = await handle_tool_call("filesystem_read", {"path": "/data/report.csv"})
    print(f"Result: {result}")

    # This will be blocked — domain is in blocked_domains
    try:
        await handle_tool_call(
            "http_request",
            {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}
        )
    except PolicyViolationError as e:
        print(f"Blocked: {e}")

    # This will be blocked — tool is in blocked_tools
    try:
        await handle_tool_call("execute_command", {"command": "cat /etc/passwd"})
    except PolicyViolationError as e:
        print(f"Blocked: {e}")

    # Programmatic check without decorator
    try:
        await guard.check("filesystem_read", {"path": "/etc/shadow"})
    except PolicyViolationError as e:
        print(f"Pre-check blocked: {e}")


if __name__ == "__main__":
    asyncio.run(main())
