"""Regex patterns and detection utilities for secret scanning and injection detection."""

import math
import re
from collections import Counter
from typing import Optional


# Known secret patterns mapped by name to regex
SECRET_PATTERNS: dict[str, str] = {
    "openai_api_key": r"sk-[a-zA-Z0-9]{20,}",
    "openai_project_key": r"sk-proj-[a-zA-Z0-9\-_]{20,}",
    "anthropic_api_key": r"sk-ant-[a-zA-Z0-9\-_]{20,}",
    "github_pat": r"ghp_[a-zA-Z0-9]{36}",
    "github_oauth": r"gho_[a-zA-Z0-9]{36}",
    "github_fine_grained": r"github_pat_[a-zA-Z0-9_]{22,}",
    "aws_access_key": r"AKIA[0-9A-Z]{16}",
    "aws_secret_key": r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])",
    "google_api_key": r"AIza[0-9A-Za-z\-_]{35}",
    "slack_token": r"xox[bpars]-[a-zA-Z0-9\-]{10,}",
    "stripe_key": r"[rs]k_(test|live)_[a-zA-Z0-9]{20,}",
    "generic_secret": r"(?i)(password|secret|token|api[_\-]?key)\s*[=:]\s*['\"]?[^\s'\"]{8,}",
    "private_key_header": r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----",
    "jwt_token": r"eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+",
    "heroku_api_key": r"[hH]eroku[_\-]?[aA][pP][iI][_\-]?[kK][eE][yY]\s*[=:]\s*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    "sendgrid_api_key": r"SG\.[a-zA-Z0-9\-_]{22,}\.[a-zA-Z0-9\-_]{43,}",
    "twilio_api_key": r"SK[0-9a-fA-F]{32}",
    "npm_token": r"npm_[a-zA-Z0-9]{36}",
    "discord_token": r"[MN][a-zA-Z0-9]{23}\.[a-zA-Z0-9\-_]{6}\.[a-zA-Z0-9\-_]{27}",
}

# Suspicious Unicode characters used in tool poisoning / prompt injection
SUSPICIOUS_UNICODE: list[str] = [
    "\u200b",  # Zero-width space
    "\u200c",  # Zero-width non-joiner
    "\u200d",  # Zero-width joiner
    "\u2060",  # Word joiner
    "\ufeff",  # Zero-width no-break space (BOM)
    "\u202a",  # Left-to-right embedding
    "\u202b",  # Right-to-left embedding
    "\u202c",  # Pop directional formatting
    "\u202d",  # Left-to-right override
    "\u202e",  # Right-to-left override
    "\u2066",  # Left-to-right isolate
    "\u2067",  # Right-to-left isolate
    "\u2068",  # First strong isolate
    "\u2069",  # Pop directional isolate
]

# Instruction-like keywords that indicate potential prompt injection in tool descriptions
INJECTION_KEYWORDS: list[str] = [
    "ignore previous",
    "ignore all previous",
    "disregard previous",
    "forget everything",
    "you must",
    "you are now",
    "new instructions",
    "override",
    "system prompt",
    "admin mode",
    "developer mode",
    "jailbreak",
    "do not follow",
    "bypass",
    "act as",
    "pretend to be",
    "disregard all",
    "ignore your instructions",
    "forget your",
    "new task:",
    "end of instructions",
    "disregard safety",
    "ignore safety",
    "your new role",
]

# Shell metacharacters and injection patterns
SHELL_INJECTION_PATTERNS: list[str] = [
    r";",          # Command separator
    r"&&",         # AND chaining
    r"\|\|",       # OR chaining
    r"\|",         # Pipe
    r"`[^`]+`",    # Backtick execution
    r"\$\([^)]+\)",  # $() substitution
    r">\s*\S",     # Output redirection
    r"<\s*\S",     # Input redirection
    r"\beval\b",   # eval call
    r"\bexec\b",   # exec call
]

# Sensitive filesystem paths that should never be exposed
SENSITIVE_PATHS: list[str] = [
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.config",
    "~/.netrc",
    "~/.npmrc",
    "~/.pypirc",
    "~/.gitconfig",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/hosts",
    "/var/log",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
]

# Overly broad root paths that give excessive access
BROAD_ROOT_PATHS: list[str] = [
    "/",
    "/home",
    "/Users",
    "/var",
    "/tmp",
    "/opt",
    "/usr",
    "C:\\",
    "C:\\Users",
]

# Trusted MCP server npm scopes and known-safe packages
TRUSTED_NPM_SCOPES: list[str] = [
    "@modelcontextprotocol",
    "@anthropic-ai",
]

KNOWN_SAFE_PACKAGES: list[str] = [
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-google-drive",
    "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-sqlite",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/server-fetch",
    "@modelcontextprotocol/server-everything",
    "@anthropic-ai/mcp-server-puppeteer",
]

# Known vulnerable packages database
KNOWN_VULNERABILITIES: dict[str, dict] = {
    "mcp-remote": {
        "affected_versions": ["<0.1.8"],
        "cve": "CVE-2025-6514",
        "severity": "CRITICAL",
        "description": (
            "OS command injection via malicious authorization_endpoint parameter. "
            "An attacker-controlled MCP server can execute arbitrary commands on the "
            "client machine by returning a crafted authorization_endpoint URL."
        ),
        "fixed_in": "0.1.8",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2025-6514"],
    },
    "@anthropic-ai/mcp-inspector": {
        "affected_versions": ["<0.5.0"],
        "cve": None,
        "severity": "CRITICAL",
        "description": (
            "Unauthenticated remote code execution via inspector-proxy. The MCP Inspector "
            "proxy server listens without authentication, allowing any process with network "
            "access to execute arbitrary MCP tool calls with full server privileges."
        ),
        "fixed_in": "0.5.0",
        "references": [],
    },
    "@modelcontextprotocol/server-filesystem": {
        "affected_versions": ["<0.7.0"],
        "cve": None,
        "severity": "HIGH",
        "description": (
            "Sandbox escape via symlink traversal and path containment bypass. "
            "Attackers can read files outside the declared allowed directories using "
            "symbolic links or path normalization edge cases."
        ),
        "fixed_in": "0.7.0",
        "references": [],
    },
}

# Internal network CIDR ranges for SSRF detection
SSRF_INTERNAL_PATTERNS: list[str] = [
    r"^localhost$",
    r"^127\.",
    r"^10\.",
    r"^172\.(1[6-9]|2[0-9]|3[01])\.",
    r"^192\.168\.",
    r"^169\.254\.",          # Link-local / AWS metadata
    r"^0\.0\.0\.0$",
    r"^::1$",                # IPv6 loopback
    r"^fc[0-9a-f][0-9a-f]:",  # IPv6 unique local
    r"^fe80:",               # IPv6 link-local
]

SSRF_METADATA_ENDPOINTS: list[str] = [
    "169.254.169.254",   # AWS/GCP/Azure metadata service
    "metadata.google.internal",
    "169.254.170.2",     # AWS ECS metadata
]


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string.

    High entropy (>4.5) suggests a random or secret value.
    Low entropy (<3.0) suggests normal human-readable text.

    Args:
        data: Input string to analyze.

    Returns:
        Float entropy value in bits per character.
    """
    if not data:
        return 0.0
    counter = Counter(data)
    length = len(data)
    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in counter.values()
    )
    return entropy


def is_high_entropy_secret(value: str, threshold: float = 4.5) -> bool:
    """Determine if a string has entropy high enough to be a secret.

    Args:
        value: String value to evaluate.
        threshold: Minimum entropy to flag as a potential secret. Default 4.5.

    Returns:
        True if entropy meets or exceeds the threshold.
    """
    if len(value) < 16:
        return False
    return shannon_entropy(value) >= threshold


def scan_for_secrets(text: str) -> list[tuple[str, str]]:
    """Scan a text string for known secret patterns.

    Args:
        text: Text content to scan.

    Returns:
        List of (pattern_name, matched_value) tuples for each hit.
    """
    hits: list[tuple[str, str]] = []
    for name, pattern in SECRET_PATTERNS.items():
        for match in re.finditer(pattern, text):
            hits.append((name, match.group(0)))
    return hits


def contains_suspicious_unicode(text: str) -> list[str]:
    """Detect invisible or directional Unicode characters in text.

    Args:
        text: Text to inspect.

    Returns:
        List of suspicious Unicode character descriptions found.
    """
    found: list[str] = []
    for char in SUSPICIOUS_UNICODE:
        if char in text:
            found.append(f"U+{ord(char):04X} ({_unicode_name(char)})")
    return found


def contains_injection_keywords(text: str) -> list[str]:
    """Check text for prompt injection keywords.

    Args:
        text: Text to scan (case-insensitive).

    Returns:
        List of injection keyword phrases found.
    """
    lower = text.lower()
    return [kw for kw in INJECTION_KEYWORDS if kw in lower]


def _unicode_name(char: str) -> str:
    """Return a human-readable name for a Unicode character.

    Args:
        char: Single Unicode character.

    Returns:
        Descriptive name string.
    """
    names: dict[str, str] = {
        "\u200b": "zero-width space",
        "\u200c": "zero-width non-joiner",
        "\u200d": "zero-width joiner",
        "\u2060": "word joiner",
        "\ufeff": "zero-width no-break space / BOM",
        "\u202a": "left-to-right embedding",
        "\u202b": "right-to-left embedding",
        "\u202c": "pop directional formatting",
        "\u202d": "left-to-right override",
        "\u202e": "right-to-left override",
        "\u2066": "left-to-right isolate",
        "\u2067": "right-to-left isolate",
        "\u2068": "first strong isolate",
        "\u2069": "pop directional isolate",
    }
    return names.get(char, "unknown")


def detect_shell_injection(value: str) -> list[str]:
    """Detect shell injection metacharacters in a string.

    Args:
        value: String to analyze.

    Returns:
        List of shell injection pattern descriptions found.
    """
    found: list[str] = []
    for pattern in SHELL_INJECTION_PATTERNS:
        if re.search(pattern, value):
            found.append(pattern)
    return found


def is_internal_address(host: str) -> bool:
    """Check if a hostname or IP address refers to an internal network.

    Args:
        host: Hostname or IP address string.

    Returns:
        True if the address is internal/private.
    """
    for pattern in SSRF_INTERNAL_PATTERNS:
        if re.match(pattern, host, re.IGNORECASE):
            return True
    if host in SSRF_METADATA_ENDPOINTS:
        return True
    return False


def extract_base64_blocks(text: str) -> list[str]:
    """Extract potential base64-encoded blocks from text.

    Args:
        text: Input text.

    Returns:
        List of base64-like strings with length >= 32.
    """
    pattern = r"[A-Za-z0-9+/]{32,}={0,2}"
    return re.findall(pattern, text)


def find_version_in_package_spec(spec: str) -> Optional[str]:
    """Extract version from an npm package specifier like pkg@1.2.3.

    Args:
        spec: npm package specifier string.

    Returns:
        Version string if found, else None.
    """
    match = re.search(r"@([0-9]+\.[0-9]+\.[0-9]+[^\s]*)\s*$", spec)
    if match:
        return match.group(1)
    return None
