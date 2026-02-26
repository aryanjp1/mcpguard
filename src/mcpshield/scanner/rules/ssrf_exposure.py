"""SSRF exposure rule module — re-exports from prompt_injection for structure."""

from mcpshield.scanner.rules.prompt_injection import SSRFExposureRule

__all__ = ["SSRFExposureRule"]
