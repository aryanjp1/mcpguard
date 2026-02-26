"""MCPS-001: Token Mismanagement and Secret Exposure detection.

Maps to OWASP MCP01 — Token Mismanagement & Secret Exposure.

Detects API keys, tokens, and passwords hardcoded in MCP server
environment variable configurations. Uses both regex pattern matching
against known secret formats and Shannon entropy analysis for
detecting high-entropy strings that are likely secrets.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from mcpshield.scanner.finding import Finding
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.patterns import SECRET_PATTERNS, is_high_entropy_secret
from mcpshield.utils.severity import Severity

if TYPE_CHECKING:
    from mcpshield.scanner.finding import ServerConfig

# Environment variable name substrings that strongly indicate a secret
SECRET_VAR_NAMES: list[str] = [
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "auth",
    "credential",
    "pat",
    "bearer",
    "signing_key",
]

# Values that look like env variable references rather than actual secrets
ENV_REFERENCE_PATTERNS: list[str] = [
    r"^\$\{[^}]+\}$",       # ${VAR_NAME}
    r"^\$[A-Z_][A-Z0-9_]*$",  # $VAR_NAME
    r"^<[^>]+>$",             # <placeholder>
    r"^\{[^}]+\}$",           # {var}
    r"^\${[^}]+}$",            # ${var} without braces
]


def _looks_like_env_reference(value: str) -> bool:
    """Check if a value is an environment variable reference, not an actual secret.

    Args:
        value: String value to check.

    Returns:
        True if the value appears to be a variable reference.
    """
    for pattern in ENV_REFERENCE_PATTERNS:
        if re.match(pattern, value.strip()):
            return True
    return False


def _is_secret_var_name(var_name: str) -> bool:
    """Check if an environment variable name suggests it holds a secret.

    Args:
        var_name: Environment variable name (case-insensitive check).

    Returns:
        True if the name matches known secret variable patterns.
    """
    lower = var_name.lower()
    return any(keyword in lower for keyword in SECRET_VAR_NAMES)


class TokenExposureRule(BaseRule):
    """Detect hardcoded secrets and API tokens in MCP server env configs.

    Checks the env block of each server configuration for:
    - Known API key patterns via regex (OpenAI, Anthropic, GitHub, AWS, etc.)
    - High-entropy strings in secret-named variables using Shannon entropy
    - JWT tokens, private key headers, and other credential formats

    Severity: CRITICAL

    References:
        - OWASP MCP Top 10: MCP01 — Token Mismanagement & Secret Exposure
        - https://owasp.org/www-project-mcp-top-10/
    """

    rule_id = "MCPS-001"
    title = "Hardcoded Secret in Environment Variables"
    owasp_mapping = "MCP01"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Scan the server env block for exposed secrets.

        Args:
            server: Parsed server configuration to analyze.

        Returns:
            List of Finding objects for each detected secret.
        """
        findings: list[Finding] = []

        for var_name, var_value in server.env.items():
            if not var_value or _looks_like_env_reference(var_value):
                continue

            detected_pattern: str | None = None
            matched_value = var_value

            # Check against known secret regex patterns
            for pattern_name, pattern in SECRET_PATTERNS.items():
                if re.search(pattern, var_value):
                    detected_pattern = pattern_name
                    break

            # If no pattern match, check entropy for suspiciously named vars
            if detected_pattern is None and _is_secret_var_name(var_name):
                if is_high_entropy_secret(var_value, threshold=4.5):
                    detected_pattern = "high_entropy_secret"

            if detected_pattern is not None:
                # Redact the actual secret in the displayed detail
                display_value = (
                    matched_value[:4] + "***" + matched_value[-2:]
                    if len(matched_value) > 6
                    else "***"
                )

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=(
                            f"A plaintext secret was detected in the environment variable "
                            f"configuration for server '{server.name}'. Hardcoded credentials "
                            "in config files can be accidentally committed to version control, "
                            "logged, or read by other processes with filesystem access. This "
                            "violates the principle of secret management and is a direct "
                            "exposure risk."
                        ),
                        severity=Severity.CRITICAL,
                        owasp_mcp=self.owasp_mapping,
                        server_name=server.name,
                        location=f"env.{var_name}",
                        detail=(
                            f"{_format_pattern_name(detected_pattern)} detected: "
                            f"{display_value}"
                        ),
                        remediation=(
                            f"Remove the secret from the config file. Instead, reference it as "
                            f"an environment variable at runtime: set {var_name} in your shell "
                            f"environment before launching, or use a secrets manager (AWS "
                            f"Secrets Manager, HashiCorp Vault, 1Password CLI) to inject it. "
                            f"Never store credentials in files that may be committed to git."
                        ),
                        references=[
                            "https://owasp.org/www-project-mcp-top-10/",
                            "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
                        ],
                        metadata={
                            "var_name": var_name,
                            "pattern_type": detected_pattern,
                        },
                    )
                )

        return findings


def _format_pattern_name(pattern_name: str) -> str:
    """Convert an internal pattern name to a human-readable label.

    Args:
        pattern_name: Internal key from SECRET_PATTERNS.

    Returns:
        Human-readable label string.
    """
    labels: dict[str, str] = {
        "openai_api_key": "OpenAI API key",
        "openai_project_key": "OpenAI project key",
        "anthropic_api_key": "Anthropic API key",
        "github_pat": "GitHub Personal Access Token",
        "github_oauth": "GitHub OAuth token",
        "github_fine_grained": "GitHub fine-grained PAT",
        "aws_access_key": "AWS access key ID",
        "aws_secret_key": "AWS secret access key",
        "google_api_key": "Google API key",
        "slack_token": "Slack API token",
        "stripe_key": "Stripe API key",
        "generic_secret": "Generic credential",
        "private_key_header": "Private key",
        "jwt_token": "JWT token",
        "heroku_api_key": "Heroku API key",
        "sendgrid_api_key": "SendGrid API key",
        "twilio_api_key": "Twilio API key",
        "npm_token": "npm auth token",
        "discord_token": "Discord bot token",
        "high_entropy_secret": "High-entropy secret string",
    }
    return labels.get(pattern_name, f"Credential ({pattern_name})")
