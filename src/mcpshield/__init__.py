"""MCPShield — Security scanner and runtime protection for MCP servers.

MCPShield detects vulnerabilities in MCP (Model Context Protocol) server
configurations and provides runtime middleware to enforce security policies
on tool invocations.

OWASP MCP Top 10 coverage:
  MCP01 — Token Mismanagement & Secret Exposure      (MCPS-001)
  MCP02 — Tool Poisoning                             (MCPS-007)
  MCP03 — Excessive Permission Scope                 (MCPS-002, MCPS-006)
  MCP04 — Command Injection                          (MCPS-004)
  MCP05 — Insufficient Authentication                (MCPS-005, MCPS-011)
  MCP06 — Context Over-sharing                       (MCPS-010)
  MCP07 — Prompt Injection                           (MCPS-007)
  MCP08 — Supply Chain                               (MCPS-003, MCPS-012)
  MCP09 — Insufficient Logging & Monitoring          (MCPS-009)
  MCP10 — SSRF & Network Exposure                    (MCPS-008)

Quick start:
    from mcpshield import scan
    result = scan()
    print(result.score)

Runtime guard:
    from mcpshield.runtime import MCPGuard, Policy
    policy = Policy.from_yaml("policy.yaml")
    guard = MCPGuard(policy=policy)
"""

__version__ = "0.1.0"
__author__ = "Aryan Sharma"

from mcpshield.scanner.engine import ScanEngine, scan
from mcpshield.scanner.finding import Finding, ScanResult

__all__ = [
    "__version__",
    "scan",
    "ScanEngine",
    "Finding",
    "ScanResult",
]
