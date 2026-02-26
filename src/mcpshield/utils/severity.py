"""Severity levels and scoring utilities for MCPShield findings."""

from enum import Enum


class Severity(str, Enum):
    """CVSS-inspired severity classification for MCPShield findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def score_penalty(self) -> int:
        """Return the score deduction for this severity level.

        Returns:
            Integer penalty applied to the security score.
        """
        penalties = {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }
        return penalties[self]

    def display_color(self) -> str:
        """Return the rich terminal color for this severity level.

        Returns:
            Rich color string for terminal rendering.
        """
        colors = {
            Severity.CRITICAL: "bold red",
            Severity.HIGH: "bold yellow",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "cyan",
            Severity.INFO: "dim",
        }
        return colors[self]

    def display_icon(self) -> str:
        """Return the display icon for this severity level.

        Returns:
            Unicode icon string for terminal display.
        """
        icons = {
            Severity.CRITICAL: "[CRIT]",
            Severity.HIGH: "[HIGH]",
            Severity.MEDIUM: "[MED] ",
            Severity.LOW: "[LOW] ",
            Severity.INFO: "[INFO]",
        }
        return icons[self]

    @property
    def order(self) -> int:
        """Numeric order for sorting (lower = more severe).

        Returns:
            Integer sort key.
        """
        order_map = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        return order_map[self]


class SecurityRating(str, Enum):
    """Overall security rating derived from score."""

    EXCELLENT = "EXCELLENT"
    GOOD = "GOOD"
    FAIR = "FAIR"
    POOR = "POOR"
    CRITICAL = "CRITICAL"


def calculate_score(findings: list) -> int:
    """Calculate the aggregate security score from a list of findings.

    Starts at 100 and deducts points per finding severity. Floor is 0.

    Args:
        findings: List of Finding objects with a severity attribute.

    Returns:
        Integer score between 0 and 100.
    """
    score = 100
    for finding in findings:
        score -= finding.severity.score_penalty()
    return max(0, score)


def score_to_rating(score: int) -> SecurityRating:
    """Convert a numeric score to a human-readable rating.

    Args:
        score: Integer score between 0 and 100.

    Returns:
        SecurityRating enum value.
    """
    if score >= 90:
        return SecurityRating.EXCELLENT
    elif score >= 70:
        return SecurityRating.GOOD
    elif score >= 50:
        return SecurityRating.FAIR
    elif score >= 25:
        return SecurityRating.POOR
    else:
        return SecurityRating.CRITICAL


def rating_color(rating: SecurityRating) -> str:
    """Return the rich terminal color for a security rating.

    Args:
        rating: SecurityRating enum value.

    Returns:
        Rich color string.
    """
    colors = {
        SecurityRating.EXCELLENT: "bold green",
        SecurityRating.GOOD: "green",
        SecurityRating.FAIR: "yellow",
        SecurityRating.POOR: "bold yellow",
        SecurityRating.CRITICAL: "bold red",
    }
    return colors[rating]
