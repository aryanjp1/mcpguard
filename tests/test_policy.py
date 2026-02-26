"""Tests for the Policy engine."""

from __future__ import annotations

import pytest

from mcpshield.runtime.policy import Policy, RateLimitConfig


def test_default_policy_loads() -> None:
    policy = Policy.default()
    assert policy.version == "1.0"
    assert len(policy.rules.blocked_tools) > 0


def test_policy_from_dict() -> None:
    policy = Policy.from_dict({
        "version": "1.0",
        "rules": {
            "blocked_tools": ["tool_a", "tool_b"],
            "approval_required": ["risky_tool"],
        },
    })
    assert policy.is_tool_blocked("tool_a")
    assert policy.requires_approval("risky_tool")
    assert not policy.is_tool_blocked("safe_tool")


def test_rate_limit_from_string() -> None:
    rl = RateLimitConfig.from_string("100/minute")
    assert rl.count == 100
    assert rl.window_seconds == 60


def test_rate_limit_from_string_hour() -> None:
    rl = RateLimitConfig.from_string("500/hour")
    assert rl.count == 500
    assert rl.window_seconds == 3600


def test_rate_limit_invalid_format() -> None:
    with pytest.raises(ValueError):
        RateLimitConfig.from_string("invalid")


def test_path_allowed_in_allowlist() -> None:
    policy = Policy.from_dict({
        "rules": {
            "tool_restrictions": {
                "read_file": {
                    "allowed_paths": ["/data/**"],
                    "blocked_paths": [],
                }
            }
        }
    })
    allowed, _ = policy.check_path_allowed("read_file", "/data/reports/file.csv")
    assert allowed


def test_path_blocked_in_blocklist() -> None:
    policy = Policy.from_dict({
        "rules": {
            "tool_restrictions": {
                "read_file": {
                    "blocked_paths": ["/etc/**"],
                }
            }
        }
    })
    allowed, reason = policy.check_path_allowed("read_file", "/etc/passwd")
    assert not allowed
    assert "blocked" in reason


def test_domain_blocked() -> None:
    policy = Policy.from_dict({
        "rules": {
            "tool_restrictions": {
                "http_request": {
                    "blocked_domains": ["169.254.169.254"],
                }
            }
        }
    })
    allowed, reason = policy.check_domain_allowed("http_request", "169.254.169.254")
    assert not allowed


def test_domain_allowed_by_allowlist() -> None:
    policy = Policy.from_dict({
        "rules": {
            "tool_restrictions": {
                "http_request": {
                    "allowed_domains": ["api.github.com"],
                }
            }
        }
    })
    allowed, _ = policy.check_domain_allowed("http_request", "api.github.com")
    assert allowed


def test_domain_not_in_allowlist_blocked() -> None:
    policy = Policy.from_dict({
        "rules": {
            "tool_restrictions": {
                "http_request": {
                    "allowed_domains": ["api.github.com"],
                }
            }
        }
    })
    allowed, _ = policy.check_domain_allowed("http_request", "evil.com")
    assert not allowed


def test_no_restriction_allows_all() -> None:
    policy = Policy.default()
    allowed, _ = policy.check_path_allowed("unrestricted_tool", "/any/path")
    assert allowed


def test_policy_file_not_found() -> None:
    with pytest.raises(FileNotFoundError):
        Policy.from_yaml("/nonexistent/policy.yaml")
