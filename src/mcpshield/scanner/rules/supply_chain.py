"""MCPS-003 and MCPS-012: Supply chain risks and known vulnerable packages.

Maps to OWASP MCP08 — Supply Chain.

MCPS-003: Unverified NPX Package Execution
  Detects use of npx -y which auto-installs and runs npm packages
  without any verification, enabling package substitution attacks,
  typosquatting, and execution of malicious packages.

MCPS-012: Known Vulnerable MCP Packages
  Checks installed MCP server packages against a database of known
  CVEs and security vulnerabilities.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Optional

from mcpshield.scanner.finding import Finding
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.patterns import (
    KNOWN_SAFE_PACKAGES,
    KNOWN_VULNERABILITIES,
    TRUSTED_NPM_SCOPES,
    find_version_in_package_spec,
)
from mcpshield.utils.severity import Severity

if TYPE_CHECKING:
    from mcpshield.scanner.finding import ServerConfig


def _extract_package_from_args(args: list[str]) -> Optional[str]:
    """Extract the npm package name from npx command arguments.

    Handles patterns like:
    - ["npx", "-y", "@scope/package"]
    - ["-y", "@scope/package@1.0.0"]
    - ["--yes", "package-name"]

    Args:
        args: List of command-line arguments.

    Returns:
        Package name string if found, else None.
    """
    skip_flags = {"-y", "--yes", "-p", "--package", "-q", "--quiet", "--no-install"}
    for arg in args:
        if arg in skip_flags:
            continue
        if arg.startswith("-"):
            continue
        # Skip node version specifiers
        if arg.startswith("--node"):
            continue
        # This looks like a package name
        if arg.startswith("@") or re.match(r"^[a-zA-Z0-9]", arg):
            return arg
    return None


def _has_auto_yes_flag(args: list[str]) -> bool:
    """Check if npx arguments include the auto-install yes flag.

    Args:
        args: Command-line arguments list.

    Returns:
        True if -y or --yes is present.
    """
    return any(arg in ("-y", "--yes") for arg in args)


def _is_trusted_package(package_name: str) -> bool:
    """Check if a package is from a trusted scope or known-safe list.

    Args:
        package_name: npm package name (may include version specifier).

    Returns:
        True if the package is trusted.
    """
    # Strip version from package@version
    base_name = package_name.split("@")[0] if "@" in package_name[1:] else package_name
    if package_name.startswith("@"):
        # Scoped package: @scope/name
        at_stripped = package_name[1:]
        base_name = "@" + at_stripped.split("@")[0]

    if base_name in KNOWN_SAFE_PACKAGES:
        return True

    for scope in TRUSTED_NPM_SCOPES:
        if base_name.startswith(scope + "/"):
            return True

    return False


def _is_version_pinned(package_name: str) -> bool:
    """Check if a package specifier includes a pinned version.

    Args:
        package_name: Full npm package specifier.

    Returns:
        True if a specific version is pinned.
    """
    version = find_version_in_package_spec(package_name)
    return version is not None


def _compare_versions(version: str, constraint: str) -> bool:
    """Simple semver comparison for vulnerability checking.

    Supports constraints in the form '<x.y.z'.

    Args:
        version: Installed version string.
        constraint: Version constraint string (e.g. '<0.1.8').

    Returns:
        True if the version satisfies the constraint (is affected).
    """
    if not constraint.startswith("<"):
        return False

    required_min = constraint[1:].strip()

    def parse(v: str) -> tuple[int, ...]:
        parts = re.sub(r"[^0-9.]", "", v).split(".")
        return tuple(int(p) for p in parts if p.isdigit())

    try:
        installed = parse(version)
        threshold = parse(required_min)
        return installed < threshold
    except (ValueError, TypeError):
        return False


def _is_affected_version(package: str, installed_version: Optional[str]) -> bool:
    """Check if an installed version falls within known affected ranges.

    Args:
        package: Package name (without version).
        installed_version: Installed version string, or None if unpinned.

    Returns:
        True if the package is affected by known vulnerabilities.
    """
    if installed_version is None:
        # Unpinned — conservatively flag as potentially affected
        return True

    vuln = KNOWN_VULNERABILITIES.get(package)
    if not vuln:
        return False

    for constraint in vuln.get("affected_versions", []):
        if _compare_versions(installed_version, constraint):
            return True

    return False


class UnverifiedNpxRule(BaseRule):
    """Detect use of npx -y for automatic package installation without verification.

    When 'npx -y' is used in an MCP server config, npm will automatically
    download and execute any package on first run without user confirmation.
    This enables:
    - Package substitution (a malicious package with same name on npm)
    - Typosquatting attacks (slight misspelling of trusted package names)
    - Unpinned packages that may silently update to malicious versions

    Severity: HIGH

    References:
        - OWASP MCP Top 10: MCP08 — Supply Chain
        - https://owasp.org/www-project-mcp-top-10/
    """

    rule_id = "MCPS-003"
    title = "Unverified NPX Package Auto-Execution"
    owasp_mapping = "MCP08"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Check for npx -y usage with unverified or unpinned packages.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for unsafe npx usage.
        """
        findings: list[Finding] = []

        command = (server.command or "").strip().lower()
        if command not in ("npx", "bunx", "pnpx", "yarn"):
            return findings

        if not _has_auto_yes_flag(server.args):
            # npx without -y does prompt for confirmation — still check pinning
            package = _extract_package_from_args(server.args)
            if package and not _is_version_pinned(package):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="NPX Package Without Pinned Version",
                        description=(
                            f"Server '{server.name}' runs '{package}' via npx without "
                            "a pinned version. Unpinned packages always resolve to the "
                            "latest version on npm, which may have been compromised, "
                            "contain breaking changes, or include new vulnerabilities "
                            "that were not present when the config was written."
                        ),
                        severity=Severity.MEDIUM,
                        owasp_mcp=self.owasp_mapping,
                        server_name=server.name,
                        location="args",
                        detail=f"Unpinned package: {package}",
                        remediation=(
                            f"Pin the package to a specific verified version: "
                            f"'{package}@<version>'. Check the package's changelog, "
                            "verify the pinned version against its published hash, "
                            "and update deliberately after reviewing release notes."
                        ),
                        references=[
                            "https://owasp.org/www-project-mcp-top-10/",
                        ],
                        metadata={"package": package, "has_auto_yes": False},
                    )
                )
            return findings

        package = _extract_package_from_args(server.args)

        if package is None:
            return findings

        is_trusted = _is_trusted_package(package)
        is_pinned = _is_version_pinned(package)

        if not is_trusted:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Untrusted NPX Package with Auto-Install",
                    description=(
                        f"Server '{server.name}' uses 'npx -y' to auto-install and "
                        f"execute '{package}', which is not from a trusted scope "
                        f"({', '.join(TRUSTED_NPM_SCOPES)}). The '-y' flag bypasses "
                        "the installation confirmation prompt, meaning this package "
                        "is downloaded and executed automatically without any user "
                        "verification. A malicious or compromised npm package could "
                        "execute arbitrary code with the user's privileges."
                    ),
                    severity=Severity.HIGH,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server.name,
                    location="command + args",
                    detail=f"Auto-installing unverified package: {package}",
                    remediation=(
                        f"Verify that '{package}' is a legitimate and maintained package. "
                        "Check its npm page, GitHub repository, and download statistics. "
                        "Pin to a specific version. Consider replacing with an equivalent "
                        "package from a trusted scope if one exists. Remove '-y' to require "
                        "manual confirmation on first install."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                        "https://owasp.org/www-community/attacks/Supply_Chain_Attack",
                    ],
                    metadata={"package": package, "trusted": False, "pinned": is_pinned},
                )
            )
        elif not is_pinned:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Trusted Package Without Version Pin",
                    description=(
                        f"Server '{server.name}' uses 'npx -y {package}' without "
                        "a pinned version. Even trusted packages from verified scopes "
                        "can have security regressions, breaking changes, or be "
                        "compromised in a supply chain attack. Without a pinned version, "
                        "every invocation may run a different (potentially malicious) version."
                    ),
                    severity=Severity.MEDIUM,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server.name,
                    location="args",
                    detail=f"Unpinned package: {package}",
                    remediation=(
                        f"Pin the package version: '{package}@<specific_version>'. "
                        "Find the current stable version on npmjs.com, verify it, "
                        "and pin to that version. Update deliberately after reviewing "
                        "changelogs for security-relevant changes."
                    ),
                    references=[
                        "https://owasp.org/www-project-mcp-top-10/",
                    ],
                    metadata={"package": package, "trusted": True, "pinned": False},
                )
            )

        return findings


class KnownVulnerablePackagesRule(BaseRule):
    """Check MCP server packages against a database of known CVEs.

    Maintains an embedded vulnerability database covering:
    - CVE-2025-6514: mcp-remote OS command injection
    - MCP Inspector unauthenticated RCE
    - server-filesystem symlink escape

    Severity: varies per CVE (CRITICAL to HIGH)

    References:
        - OWASP MCP Top 10: MCP08 — Supply Chain
        - CVE-2025-6514: https://nvd.nist.gov/vuln/detail/CVE-2025-6514
    """

    rule_id = "MCPS-012"
    title = "Known Vulnerable MCP Package Detected"
    owasp_mapping = "MCP08"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Check all packages in server config against the vulnerability DB.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for each vulnerable package detected.
        """
        findings: list[Finding] = []

        # Collect all package references from args
        packages_to_check: list[tuple[str, Optional[str]]] = []

        all_args = " ".join(server.args)
        for vuln_package in KNOWN_VULNERABILITIES:
            if vuln_package in all_args or vuln_package in (server.command or ""):
                # Try to extract version
                version = find_version_in_package_spec(
                    f"{vuln_package}@" + (
                        re.search(
                            re.escape(vuln_package) + r"@([^\s\"']+)",
                            all_args,
                        ) or type("", (), {"group": lambda self, x: ""})()
                    ).group(1) or ""
                )
                packages_to_check.append((vuln_package, version))

        for package_name, installed_version in packages_to_check:
            vuln = KNOWN_VULNERABILITIES.get(package_name)
            if not vuln:
                continue

            if not _is_affected_version(package_name, installed_version):
                continue

            cve_str = vuln.get("cve") or "No CVE assigned"
            fixed_in = vuln.get("fixed_in", "unknown")
            sev_str = str(vuln.get("severity", "HIGH"))
            severity = Severity(sev_str)

            version_detail = (
                f"Installed: {installed_version}" if installed_version
                else "Version unpinned (potentially affected)"
            )

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=f"Known Vulnerable Package: {package_name}",
                    description=(
                        f"Server '{server.name}' uses '{package_name}', which has a known "
                        f"security vulnerability. {vuln['description']}"
                    ),
                    severity=severity,
                    owasp_mcp=self.owasp_mapping,
                    server_name=server.name,
                    location="args / command",
                    detail=(
                        f"{cve_str} | {version_detail} | Fixed in: {fixed_in}"
                    ),
                    remediation=(
                        f"Update '{package_name}' to version {fixed_in} or later. "
                        f"Pin the version in your config to '{package_name}@{fixed_in}'. "
                        "Review whether the vulnerability has been exploited in your "
                        "environment and audit recent tool invocations."
                    ),
                    references=(
                        vuln.get("references", [])
                        + ["https://owasp.org/www-project-mcp-top-10/"]
                    ),
                    metadata={
                        "package": package_name,
                        "cve": vuln.get("cve"),
                        "installed_version": installed_version,
                        "fixed_in": fixed_in,
                    },
                )
            )

        return findings
