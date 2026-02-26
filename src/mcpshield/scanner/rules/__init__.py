"""Security rules for the MCPShield scanner.

Each rule maps to one or more OWASP MCP Top 10 categories and performs
static analysis on MCP server configurations to detect vulnerabilities.
"""

from mcpshield.scanner.rules.auth_weakness import AuthWeaknessRule
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.scanner.rules.command_injection import CommandInjectionRule
from mcpshield.scanner.rules.context_leakage import ContextLeakageRule, UnsafeTransportRule
from mcpshield.scanner.rules.excessive_permissions import (
    ExcessivePermissionsRule,
    FilesystemAccessRule,
)
from mcpshield.scanner.rules.logging_gaps import LoggingGapsRule
from mcpshield.scanner.rules.prompt_injection import SSRFExposureRule
from mcpshield.scanner.rules.supply_chain import KnownVulnerablePackagesRule, UnverifiedNpxRule
from mcpshield.scanner.rules.token_exposure import TokenExposureRule
from mcpshield.scanner.rules.tool_poisoning import ToolPoisoningRule

# Default rule set — all rules active by default
DEFAULT_RULES: list[type[BaseRule]] = [
    TokenExposureRule,
    FilesystemAccessRule,
    UnverifiedNpxRule,
    CommandInjectionRule,
    AuthWeaknessRule,
    ExcessivePermissionsRule,
    ToolPoisoningRule,
    SSRFExposureRule,
    LoggingGapsRule,
    ContextLeakageRule,
    UnsafeTransportRule,
    KnownVulnerablePackagesRule,
]

__all__ = [
    "BaseRule",
    "TokenExposureRule",
    "FilesystemAccessRule",
    "UnverifiedNpxRule",
    "CommandInjectionRule",
    "AuthWeaknessRule",
    "ExcessivePermissionsRule",
    "ToolPoisoningRule",
    "SSRFExposureRule",
    "LoggingGapsRule",
    "ContextLeakageRule",
    "UnsafeTransportRule",
    "KnownVulnerablePackagesRule",
    "DEFAULT_RULES",
]
