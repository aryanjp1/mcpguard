"""Core scanning engine for MCPShield.

The ScanEngine orchestrates the full scanning pipeline:
1. Parse the MCP config file into ServerConfig objects
2. Run all enabled security rules against each server
3. Compute a security score from the findings
4. Return a ScanResult with all findings and metadata
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from mcpshield.scanner.config_parser import (
    ConfigParseError,
    get_default_config_paths,
    parse_config_file,
    parse_config_string,
)
from mcpshield.scanner.finding import ScanResult, ServerConfig
from mcpshield.scanner.rules import DEFAULT_RULES
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.severity import Severity, calculate_score, score_to_rating


class ScanEngine:
    """Orchestrates scanning of MCP server configuration files.

    The engine loads a set of rules, parses a config file, and runs
    each rule against each server configuration. Results are aggregated
    into a ScanResult with a computed security score.

    Args:
        rules: List of rule classes to instantiate and run. Defaults to
               the full DEFAULT_RULES set.
        skip_rules: List of rule IDs to skip during scanning.

    Example:
        engine = ScanEngine()
        result = engine.scan_file(Path("claude_desktop_config.json"))
        print(result.score)
    """

    def __init__(
        self,
        rules: Optional[list[type[BaseRule]]] = None,
        skip_rules: Optional[list[str]] = None,
    ) -> None:
        rule_classes = rules if rules is not None else DEFAULT_RULES
        skip = set(skip_rules or [])
        self._rules: list[BaseRule] = [
            cls() for cls in rule_classes if cls.rule_id not in skip
        ]

    def scan_file(self, config_path: Path) -> ScanResult:
        """Scan a single MCP config file and return all findings.

        Args:
            config_path: Path to the MCP server configuration file.

        Returns:
            ScanResult with all findings, score, and metadata.

        Raises:
            FileNotFoundError: If the config file does not exist.
            ConfigParseError: If the file cannot be parsed.
        """
        servers = parse_config_file(config_path)
        return self._run(str(config_path), servers)

    def scan_string(self, content: str, fmt: str = "json") -> ScanResult:
        """Scan MCP config provided as a raw string.

        Args:
            content: Raw configuration string.
            fmt: Format of the string — 'json' or 'yaml'.

        Returns:
            ScanResult with all findings.
        """
        servers = parse_config_string(content, fmt)
        return self._run("<string>", servers)

    def scan_default_configs(self) -> list[ScanResult]:
        """Scan all auto-detected default MCP config locations on this system.

        Searches for Claude Desktop and Cursor MCP configs in their
        standard platform-specific paths.

        Returns:
            List of ScanResult objects, one per config file found.
        """
        paths = get_default_config_paths()
        results = []
        for path in paths:
            try:
                results.append(self.scan_file(path))
            except (ConfigParseError, FileNotFoundError):
                pass
        return results

    def _run(self, config_path: str, servers: list[ServerConfig]) -> ScanResult:
        """Execute all rules against a list of server configs.

        Args:
            config_path: String representation of the config source.
            servers: List of parsed ServerConfig objects.

        Returns:
            ScanResult aggregating all findings.
        """
        all_findings = []

        # Per-server rule checks
        for rule in self._rules:
            for server in servers:
                try:
                    findings = rule.check(server)
                    all_findings.extend(findings)
                except Exception:
                    # Individual rule failures should not abort the scan
                    pass

        # Global (cross-server) rule checks
        for rule in self._rules:
            try:
                global_findings = rule.check_global(servers)
                # Deduplicate: global_check calls check() per server, so avoid double-adding
                # Only add findings that weren't already captured per-server
                for f in global_findings:
                    if f not in all_findings:
                        all_findings.append(f)
            except Exception:
                pass

        score = calculate_score(all_findings)
        rating = score_to_rating(score)

        return ScanResult(
            config_path=config_path,
            servers_found=len(servers),
            findings=all_findings,
            score=score,
            rating=rating.value,
        )


def scan(
    config_path: Optional[Path] = None,
    skip_rules: Optional[list[str]] = None,
) -> ScanResult:
    """Convenience function to run a scan with default settings.

    If no config_path is provided, attempts to auto-detect standard
    MCP config locations on the current platform.

    Args:
        config_path: Optional explicit path to scan. If None, auto-detects.
        skip_rules: Optional list of rule IDs to skip.

    Returns:
        ScanResult from the scan.

    Raises:
        FileNotFoundError: If no config file is found or provided.
    """
    engine = ScanEngine(skip_rules=skip_rules)

    if config_path is not None:
        return engine.scan_file(config_path)

    paths = get_default_config_paths()
    if not paths:
        raise FileNotFoundError(
            "No MCP config file found in default locations. "
            "Use --config to specify a path."
        )

    # Scan the first found config and return its result
    return engine.scan_file(paths[0])
