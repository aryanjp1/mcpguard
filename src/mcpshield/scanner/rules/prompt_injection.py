"""MCPS-008: SSRF and network exposure via MCP tool parameters.

Maps to OWASP MCP10 — SSRF & Network Exposure.

Detects MCP servers and tools that accept arbitrary URLs or hostnames
without validation, enabling Server-Side Request Forgery attacks where
an attacker or injected prompt can redirect tool HTTP calls to internal
services, cloud metadata endpoints, or other restricted hosts.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from mcpshield.scanner.finding import Finding
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.patterns import SSRF_METADATA_ENDPOINTS, is_internal_address
from mcpshield.utils.severity import Severity

if TYPE_CHECKING:
    from mcpshield.scanner.finding import ServerConfig

# Parameter names that suggest URL input
URL_PARAM_NAMES: list[str] = [
    "url",
    "uri",
    "endpoint",
    "host",
    "hostname",
    "target",
    "destination",
    "webhook",
    "callback",
    "redirect",
    "proxy",
    "fetch_url",
    "request_url",
    "api_endpoint",
    "base_url",
]

# MCP server packages known to make outbound HTTP requests
HTTP_REQUEST_PACKAGES: list[str] = [
    "server-fetch",
    "server-puppeteer",
    "server-brave-search",
    "@modelcontextprotocol/server-fetch",
    "mcp-server-fetch",
    "mcp-fetch",
]

# Internal IP ranges for quick text scan
INTERNAL_IP_REGEX = re.compile(
    r"\b(127\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|169\.254\.)",
)


class SSRFExposureRule(BaseRule):
    """Detect SSRF vectors via unrestricted URL parameters in MCP tools.

    SSRF via MCP is particularly dangerous because LLM agents actively
    generate tool arguments, meaning an attacker who can inject into
    the prompt can control the URL passed to HTTP-fetching tools. This
    allows access to:
    - AWS/GCP/Azure metadata endpoints (169.254.169.254)
    - Internal Kubernetes services
    - localhost services not exposed externally

    Severity: MEDIUM

    References:
        - OWASP MCP Top 10: MCP10 — SSRF & Network Exposure
        - OWASP SSRF Prevention: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
    """

    rule_id = "MCPS-008"
    title = "Potential SSRF via Unrestricted URL Parameter"
    owasp_mapping = "MCP10"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Scan server configuration for SSRF exposure indicators.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for SSRF vectors detected.
        """
        findings: list[Finding] = []
        raw_str = str(server.raw).lower()
        all_args_str = " ".join(server.args).lower()

        # Check if server is an HTTP-fetching type
        is_fetch_server = any(
            pkg.lower() in all_args_str for pkg in HTTP_REQUEST_PACKAGES
        )

        # Check for URL parameter names in tool definitions
        for param in URL_PARAM_NAMES:
            if f'"{param}"' in raw_str or f"'{param}'" in raw_str:
                # Check if there's any domain allowlist configured
                has_allowlist = any(
                    keyword in raw_str
                    for keyword in [
                        "allowed_domains",
                        "allowlist",
                        "whitelist",
                        "allowed_hosts",
                        "domain_filter",
                    ]
                )

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=f"URL Parameter '{param}' Without Domain Restriction",
                        description=(
                            f"Server '{server.name}' exposes a URL parameter ('{param}') "
                            "without apparent domain allowlisting. When LLM agents control "
                            "this parameter, a prompt injection attack or malicious prompt "
                            "can redirect requests to internal infrastructure, cloud metadata "
                            "services (169.254.169.254), or other restricted endpoints."
                        ),
                        severity=Severity.MEDIUM,
                        owasp_mcp=self.owasp_mapping,
                        server_name=server.name,
                        location=f"tool parameter: {param}",
                        detail=(
                            f"URL parameter '{param}' found without domain allowlist"
                            + (" (allowlist detected but verify coverage)" if has_allowlist else "")
                        ),
                        remediation=(
                            f"Implement a domain allowlist for the '{param}' parameter. "
                            "Only permit requests to explicitly listed domains. Block all "
                            "requests to internal IP ranges (10.x, 172.16-31.x, 192.168.x, "
                            "169.254.x) and loopback addresses. Validate URLs server-side "
                            "after parsing to prevent bypass via URL encoding or redirects."
                        ),
                        references=[
                            "https://owasp.org/www-project-mcp-top-10/",
                            "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
                        ],
                        metadata={"param_name": param, "has_allowlist": has_allowlist},
                    )
                )
                break  # One finding per server for URL params

        # Check for hardcoded internal addresses in config
        if INTERNAL_IP_REGEX.search(raw_str):
            for endpoint in SSRF_METADATA_ENDPOINTS:
                if endpoint in raw_str:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Cloud Metadata Endpoint in MCP Configuration",
                            description=(
                                f"Server '{server.name}' configuration references the cloud "
                                f"metadata endpoint '{endpoint}'. This endpoint provides "
                                "instance credentials, roles, and configuration data to "
                                "code running on cloud VMs. An MCP server that contacts "
                                "this endpoint can steal IAM credentials."
                            ),
                            severity=Severity.HIGH,
                            owasp_mcp=self.owasp_mapping,
                            server_name=server.name,
                            location="server configuration",
                            detail=f"Metadata endpoint reference: {endpoint}",
                            remediation=(
                                "Remove any references to cloud metadata endpoints from "
                                "MCP server configurations. These addresses should never "
                                "appear in tool definitions or server configs unless the "
                                "server explicitly needs to access instance metadata — "
                                "which should be done via the cloud SDK, not MCP tools."
                            ),
                            references=[
                                "https://owasp.org/www-project-mcp-top-10/",
                            ],
                            metadata={"metadata_endpoint": endpoint},
                        )
                    )

        # Flag HTTP-fetching servers without explicit SSRF protection
        if is_fetch_server:
            has_ssrf_protection = any(
                keyword in raw_str
                for keyword in [
                    "allowed_domains",
                    "blocked_domains",
                    "domain_filter",
                    "url_filter",
                    "allowlist",
                    "blocklist",
                ]
            )
            if not has_ssrf_protection:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="HTTP-Fetching MCP Server Without SSRF Protections",
                        description=(
                            f"Server '{server.name}' is a web-fetching MCP server but no "
                            "SSRF protection configuration was detected. Fetch servers "
                            "that accept arbitrary URLs from LLM-generated arguments are "
                            "one of the most common MCP SSRF vectors."
                        ),
                        severity=Severity.MEDIUM,
                        owasp_mcp=self.owasp_mapping,
                        server_name=server.name,
                        location="server configuration",
                        detail="HTTP-fetching server without domain allowlist/blocklist",
                        remediation=(
                            "Configure allowed_domains or blocked_domains for this server. "
                            "At minimum, block all RFC 1918 private address ranges and the "
                            "169.254.0.0/16 link-local range. Prefer an allowlist approach "
                            "where only explicitly permitted domains are accessible."
                        ),
                        references=[
                            "https://owasp.org/www-project-mcp-top-10/",
                        ],
                    )
                )

        return findings
