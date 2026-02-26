"""Data models for scanner findings."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, Field

from mcpshield.utils.severity import Severity


class Finding(BaseModel):
    """Represents a single security finding from a scan.

    Attributes:
        rule_id: Unique rule identifier (e.g. MCPS-001).
        title: Short human-readable title.
        description: Detailed explanation of the vulnerability.
        severity: Severity level of the finding.
        owasp_mcp: OWASP MCP Top 10 category mapping (e.g. MCP01).
        server_name: Name of the MCP server configuration affected.
        location: Config path or field where the issue was found.
        detail: Specific value or evidence extracted from the config.
        remediation: Actionable fix guidance.
        references: List of relevant URLs or identifiers.
        metadata: Optional additional structured data.
    """

    rule_id: str = Field(..., description="Unique rule identifier")
    title: str = Field(..., description="Short finding title")
    description: str = Field(..., description="Detailed vulnerability description")
    severity: Severity = Field(..., description="Finding severity level")
    owasp_mcp: str = Field(..., description="OWASP MCP Top 10 category")
    server_name: str = Field(default="", description="Affected MCP server name")
    location: str = Field(default="", description="Config location of the issue")
    detail: str = Field(default="", description="Specific evidence or value")
    remediation: str = Field(default="", description="How to fix this issue")
    references: list[str] = Field(default_factory=list, description="Reference URLs")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Extra data")

    class Config:
        """Pydantic model configuration."""

        use_enum_values = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a plain dictionary.

        Returns:
            Dictionary representation suitable for JSON serialization.
        """
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "owasp_mcp": self.owasp_mcp,
            "server_name": self.server_name,
            "location": self.location,
            "detail": self.detail,
            "remediation": self.remediation,
            "references": self.references,
            "metadata": self.metadata,
        }


class ScanResult(BaseModel):
    """Aggregate result of a full config scan.

    Attributes:
        config_path: Path to the scanned configuration file.
        scan_time: ISO timestamp when the scan was performed.
        servers_found: Number of MCP server entries parsed.
        findings: All security findings from this scan.
        score: Computed security score (0-100).
        rating: Human-readable security rating.
    """

    config_path: str = Field(..., description="Path to scanned config file")
    scan_time: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO timestamp of scan",
    )
    servers_found: int = Field(default=0, description="Number of servers scanned")
    findings: list[Finding] = Field(default_factory=list, description="All findings")
    score: int = Field(default=100, description="Security score 0-100")
    rating: str = Field(default="EXCELLENT", description="Security rating")

    def findings_by_severity(self, severity: Severity) -> list[Finding]:
        """Return all findings matching a specific severity.

        Args:
            severity: Severity level to filter by.

        Returns:
            Filtered list of findings.
        """
        return [f for f in self.findings if f.severity == severity]

    def critical_count(self) -> int:
        """Return count of CRITICAL findings."""
        return len(self.findings_by_severity(Severity.CRITICAL))

    def high_count(self) -> int:
        """Return count of HIGH findings."""
        return len(self.findings_by_severity(Severity.HIGH))

    def medium_count(self) -> int:
        """Return count of MEDIUM findings."""
        return len(self.findings_by_severity(Severity.MEDIUM))

    def low_count(self) -> int:
        """Return count of LOW findings."""
        return len(self.findings_by_severity(Severity.LOW))

    def sorted_findings(self) -> list[Finding]:
        """Return findings sorted by severity (most severe first).

        Returns:
            Sorted list of findings.
        """
        return sorted(self.findings, key=lambda f: f.severity.order)

    def has_severity(self, severity: Severity) -> bool:
        """Check if any finding matches the given severity.

        Args:
            severity: Severity level to check for.

        Returns:
            True if at least one finding has this severity.
        """
        return any(f.severity == severity for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the scan result to a plain dictionary.

        Returns:
            Dictionary suitable for JSON serialization.
        """
        return {
            "config_path": self.config_path,
            "scan_time": self.scan_time,
            "servers_found": self.servers_found,
            "score": self.score,
            "rating": self.rating,
            "summary": {
                "critical": self.critical_count(),
                "high": self.high_count(),
                "medium": self.medium_count(),
                "low": self.low_count(),
                "total": len(self.findings),
            },
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }


class ServerConfig(BaseModel):
    """Parsed representation of a single MCP server configuration entry.

    Attributes:
        name: Server identifier from the config.
        command: Executable command to launch the server.
        args: Command-line arguments.
        env: Environment variables.
        transport: Transport type (stdio, http, sse).
        url: URL for HTTP/SSE transport.
        raw: Original raw config dict for reference.
    """

    name: str
    command: Optional[str] = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    transport: str = Field(default="stdio")
    url: Optional[str] = None
    raw: dict[str, Any] = Field(default_factory=dict)
