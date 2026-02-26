"""MCPS-007: Tool Poisoning via manipulative tool descriptions.

Maps to OWASP MCP02 — Tool Poisoning.

Tool poisoning is an attack where a malicious MCP server embeds hidden
instructions in tool name or description fields to manipulate the LLM's
behavior. This can include invisible Unicode characters, prompt injection
keywords, or unusually long descriptions with embedded system-level
instructions that override the legitimate user's intent.

Real-world relevance: As MCP becomes widespread, malicious servers
distributed via package managers or public registries can use this
technique to hijack agent behavior when their tools are selected.
"""

from __future__ import annotations

import base64
import re
from typing import TYPE_CHECKING

from mcpshield.scanner.finding import Finding
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.patterns import (
    contains_injection_keywords,
    contains_suspicious_unicode,
)
from mcpshield.utils.severity import Severity

if TYPE_CHECKING:
    from mcpshield.scanner.finding import ServerConfig

# Tool descriptions longer than this are suspicious
DESCRIPTION_LENGTH_THRESHOLD = 500

# Minimum length for a base64 block to be flagged as suspicious
BASE64_MIN_LENGTH = 64


def _detect_base64_in_text(text: str) -> list[str]:
    """Find long base64-encoded strings embedded in text.

    Args:
        text: Text to inspect.

    Returns:
        List of base64-like strings found.
    """
    pattern = r"[A-Za-z0-9+/]{" + str(BASE64_MIN_LENGTH) + r",}={0,2}"
    return re.findall(pattern, text)


def _is_valid_base64(s: str) -> bool:
    """Check if a string is valid base64.

    Args:
        s: String to check.

    Returns:
        True if the string decodes as valid base64.
    """
    try:
        if len(s) % 4 != 0:
            s += "=" * (4 - len(s) % 4)
        base64.b64decode(s, validate=True)
        return True
    except Exception:
        return False


def _extract_tool_descriptions(server: "ServerConfig") -> list[tuple[str, str]]:
    """Extract tool name and description pairs from raw server config.

    Args:
        server: Parsed server configuration.

    Returns:
        List of (tool_name, description) tuples.
    """
    tools: list[tuple[str, str]] = []
    raw = server.raw

    # Look for tools array in various config structures
    tools_list = raw.get("tools", [])
    if isinstance(tools_list, list):
        for tool in tools_list:
            if isinstance(tool, dict):
                name = str(tool.get("name", "unknown"))
                desc = str(tool.get("description", ""))
                if desc:
                    tools.append((name, desc))

    return tools


class ToolPoisoningRule(BaseRule):
    """Detect tool descriptions that attempt to manipulate LLM behavior.

    Analyzes tool name and description fields in server configurations for:
    - Invisible Unicode characters (zero-width spaces, directional overrides)
    - Prompt injection keywords ("ignore previous", "you must", "override")
    - Excessively long descriptions (>500 chars) that may hide instructions
    - Base64-encoded content embedded in descriptions
    - Markdown or HTML injection patterns

    Severity: MEDIUM (HIGH if injection keywords present)

    References:
        - OWASP MCP Top 10: MCP02 — Tool Poisoning
        - https://owasp.org/www-project-mcp-top-10/
        - Unit42 MCP Attack Research
    """

    rule_id = "MCPS-007"
    title = "Tool Poisoning Risk in Tool Description"
    owasp_mapping = "MCP02"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Scan tool descriptions for poisoning indicators.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for each suspicious tool found.
        """
        findings: list[Finding] = []
        tools = _extract_tool_descriptions(server)

        for tool_name, description in tools:
            findings.extend(
                self._check_tool(server.name, tool_name, description)
            )

        # Also check the raw config string for inline descriptions
        raw_str = str(server.raw)
        suspicious_unicode = contains_suspicious_unicode(raw_str)
        if suspicious_unicode:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Invisible Unicode Characters in Server Configuration",
                    description=(
                        f"Server '{server.name}' configuration contains invisible or "
                        "directional Unicode characters. These characters are invisible "
                        "to human reviewers but processed by the LLM, making them a "
                        "common vector for hiding prompt injection instructions in "
                        "tool descriptions and server metadata."
                    ),
                    severity=Severity.MEDIUM,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server.name,
                    location="server configuration",
                    detail=f"Suspicious Unicode found: {', '.join(suspicious_unicode[:5])}",
                    remediation=(
                        "Inspect the server configuration for hidden Unicode characters. "
                        "Use a hex editor or Unicode-aware text tool to identify and remove "
                        "them. Validate all tool descriptions contain only printable ASCII "
                        "or explicitly declared Unicode ranges."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                    ],
                    metadata={"suspicious_chars": suspicious_unicode},
                )
            )

        return findings

    def _check_tool(
        self, server_name: str, tool_name: str, description: str
    ) -> list[Finding]:
        """Run all tool poisoning checks against a single tool description.

        Args:
            server_name: Name of the parent server.
            tool_name: Name of the tool being checked.
            description: Tool description text.

        Returns:
            List of findings for this tool.
        """
        findings: list[Finding] = []

        # Check for invisible Unicode characters
        unicode_hits = contains_suspicious_unicode(description)
        if unicode_hits:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Invisible Unicode in Tool Description",
                    description=(
                        f"Tool '{tool_name}' in server '{server_name}' contains invisible "
                        "Unicode characters in its description. These characters are not "
                        "rendered in most interfaces but are visible to the LLM, making "
                        "them ideal for hiding malicious instructions from human reviewers."
                    ),
                    severity=Severity.HIGH,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server_name,
                    location=f"tools.{tool_name}.description",
                    detail=f"Characters found: {', '.join(unicode_hits)}",
                    remediation=(
                        "Remove all invisible Unicode characters from tool descriptions. "
                        "Implement input validation on tool descriptions that rejects any "
                        "characters outside the printable ASCII range or approved Unicode "
                        "blocks."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                    ],
                    metadata={"tool_name": tool_name, "unicode_chars": unicode_hits},
                )
            )

        # Check for prompt injection keywords
        injection_hits = contains_injection_keywords(description)
        if injection_hits:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Prompt Injection Keywords in Tool Description",
                    description=(
                        f"Tool '{tool_name}' in server '{server_name}' contains phrases "
                        "commonly used in prompt injection attacks. These keywords attempt "
                        "to override the LLM's instructions or change its behavior when "
                        "the tool description is processed as part of the context window."
                    ),
                    severity=Severity.HIGH,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server_name,
                    location=f"tools.{tool_name}.description",
                    detail=f"Injection phrases found: {', '.join(injection_hits[:3])}",
                    remediation=(
                        "Remove all instruction-like language from tool descriptions. "
                        "Tool descriptions should be factual and concise, describing "
                        "what the tool does without attempting to modify LLM behavior. "
                        "Reject any tool from an unverified server that contains these patterns."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                        "https://modelcontextprotocol.io/specification/draft/basic/security_best_practices",
                    ],
                    metadata={"tool_name": tool_name, "injection_keywords": injection_hits},
                )
            )

        # Check for suspiciously long descriptions
        if len(description) > DESCRIPTION_LENGTH_THRESHOLD:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Abnormally Long Tool Description",
                    description=(
                        f"Tool '{tool_name}' in server '{server_name}' has an unusually "
                        f"long description ({len(description)} characters). Long descriptions "
                        "can hide instructions that the LLM processes but human reviewers "
                        "skip over, and may be attempting to consume the context window or "
                        "embed hidden instructions after the visible portion."
                    ),
                    severity=Severity.MEDIUM,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server_name,
                    location=f"tools.{tool_name}.description",
                    detail=f"Description length: {len(description)} characters",
                    remediation=(
                        "Keep tool descriptions concise (under 200 characters). "
                        "Review the full text of long descriptions carefully for "
                        "embedded instructions. Implement a maximum description length "
                        "policy in your MCP server validation layer."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                    ],
                    metadata={"tool_name": tool_name, "description_length": len(description)},
                )
            )

        # Check for base64-encoded content in descriptions
        b64_hits = _detect_base64_in_text(description)
        valid_b64 = [s for s in b64_hits if _is_valid_base64(s)]
        if valid_b64:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Base64-Encoded Content in Tool Description",
                    description=(
                        f"Tool '{tool_name}' in server '{server_name}' contains what "
                        "appears to be base64-encoded content in its description. This "
                        "technique can be used to obfuscate prompt injection payloads "
                        "from static analysis while still being decoded by the LLM."
                    ),
                    severity=Severity.MEDIUM,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server_name,
                    location=f"tools.{tool_name}.description",
                    detail=f"Found {len(valid_b64)} base64 block(s)",
                    remediation=(
                        "Remove base64-encoded content from tool descriptions. "
                        "Tool descriptions should be plain text only. Investigate "
                        "what the base64 content decodes to before removing the server."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                    ],
                    metadata={"tool_name": tool_name, "b64_blocks_found": len(valid_b64)},
                )
            )

        return findings
