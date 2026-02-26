# Changelog

All notable changes to MCPShield are documented here.

## [0.1.0] - 2026-02-26

### Added

- Static config scanner with 12 security rules covering all OWASP MCP Top 10 categories
- Support for Claude Desktop, Cursor, and generic JSON/YAML MCP configs
- Auto-detection of MCP config locations on macOS, Windows, and Linux
- Terminal report with Rich formatting and severity-colored output
- JSON report for programmatic consumption and CI/CD integration
- SARIF 2.1.0 report for GitHub Security tab integration
- Self-contained HTML report with no external dependencies
- Runtime guard middleware (MCPGuard) with policy enforcement
- YAML-based policy engine with tool blocking, path/domain restrictions
- Token bucket rate limiting per tool
- Human approval workflow support
- Structured JSON Lines audit logging
- CLI with `scan`, `check-package`, `init-policy`, `validate-policy` commands
- `--fail-on` flag for CI/CD pipeline integration
- Known vulnerability database (CVE-2025-6514, MCP Inspector RCE, filesystem escape)
- Shannon entropy analysis for detecting high-entropy secrets
- Extensible rule API — write custom rules by extending `BaseRule`

### Security Rules

| Rule ID  | Title                                    | Severity | OWASP MCP |
|----------|------------------------------------------|----------|-----------|
| MCPS-001 | Hardcoded Secret in Environment Variables | CRITICAL | MCP01     |
| MCPS-002 | Overly Broad Filesystem Access           | HIGH     | MCP03     |
| MCPS-003 | Unverified NPX Package Auto-Execution    | HIGH     | MCP08     |
| MCPS-004 | Command Injection Vector                 | CRITICAL | MCP04     |
| MCPS-005 | Missing Authentication on MCP Server     | HIGH     | MCP05     |
| MCPS-006 | Excessive Tool Permission Scope          | HIGH     | MCP03     |
| MCPS-007 | Tool Poisoning Risk                      | MEDIUM   | MCP02     |
| MCPS-008 | SSRF via Unrestricted URL Parameter      | MEDIUM   | MCP10     |
| MCPS-009 | Missing Audit Logging                    | LOW      | MCP09     |
| MCPS-010 | Context Leakage via Shared Session State | HIGH     | MCP06     |
| MCPS-011 | stdio Server Without Sandboxing          | MEDIUM   | MCP05     |
| MCPS-012 | Known Vulnerable MCP Package             | CRITICAL | MCP08     |
