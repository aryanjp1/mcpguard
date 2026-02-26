"""Utility modules for MCPShield."""

from mcpshield.utils.patterns import (
    SECRET_PATTERNS,
    SUSPICIOUS_UNICODE,
    INJECTION_KEYWORDS,
    KNOWN_VULNERABILITIES,
    shannon_entropy,
    is_high_entropy_secret,
    scan_for_secrets,
    contains_suspicious_unicode,
    contains_injection_keywords,
    detect_shell_injection,
    is_internal_address,
)
from mcpshield.utils.severity import (
    Severity,
    SecurityRating,
    calculate_score,
    score_to_rating,
    rating_color,
)

__all__ = [
    "SECRET_PATTERNS",
    "SUSPICIOUS_UNICODE",
    "INJECTION_KEYWORDS",
    "KNOWN_VULNERABILITIES",
    "shannon_entropy",
    "is_high_entropy_secret",
    "scan_for_secrets",
    "contains_suspicious_unicode",
    "contains_injection_keywords",
    "detect_shell_injection",
    "is_internal_address",
    "Severity",
    "SecurityRating",
    "calculate_score",
    "score_to_rating",
    "rating_color",
]
