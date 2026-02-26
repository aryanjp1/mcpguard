"""MCPS-004: Command Injection via MCP server tool execution.

Maps to OWASP MCP04 — Command Injection.

Detects MCP server configurations where shell metacharacters, command
chaining operators, or dangerous shell invocation patterns are present
in the command or args fields. These patterns can allow attackers or
malicious prompts to inject arbitrary OS commands.

Real-world reference: CVE-2025-6514 (mcp-remote command injection via
crafted authorization_endpoint URLs) demonstrates how MCP configurations
can enable OS command execution.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from mcpshield.scanner.finding import Finding
from mcpshield.scanner.rules.base import BaseRule
from mcpshield.utils.severity import Severity

if TYPE_CHECKING:
    from mcpshield.scanner.finding import ServerConfig


# Shell commands that indicate direct shell invocation
SHELL_INVOCATION_COMMANDS: list[str] = [
    "sh",
    "bash",
    "zsh",
    "fish",
    "ksh",
    "dash",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
]

# Dangerous flags used to pass shell strings directly
SHELL_FLAGS: list[str] = ["-c", "/c", "-Command", "-EncodedCommand"]

# Patterns in arguments that signal potential injection
INJECTION_ARGUMENT_PATTERNS: list[tuple[str, str]] = [
    (r";", "command separator (;)"),
    (r"&&", "AND chain (&&)"),
    (r"\|\|", "OR chain (||)"),
    (r"(?<!\|)\|(?!\|)", "pipe operator (|)"),
    (r"`[^`]+`", "backtick command substitution"),
    (r"\$\([^)]+\)", "$() command substitution"),
    (r">\s*\S", "output redirection (>)"),
    (r"<\s*\S", "input redirection (<)"),
    (r"\beval\s", "eval invocation"),
    (r"\bexec\s", "exec invocation"),
    (r"\$\{IFS\}", "IFS shell variable"),
]

# Environment variable values that could inject shell commands
ENV_INJECTION_PATTERNS: list[tuple[str, str]] = [
    (r";", "semicolon separator"),
    (r"&&", "AND operator"),
    (r"\|\|", "OR operator"),
    (r"`", "backtick substitution"),
    (r"\$\(", "command substitution"),
    (r"\beval\b", "eval keyword"),
]


class CommandInjectionRule(BaseRule):
    """Detect command injection vectors in MCP server command configurations.

    Analyzes the command and args fields for:
    - Direct shell invocation with -c flag (sh -c, bash -c, cmd /c)
    - Shell metacharacters in argument values
    - Template variable patterns that could be user-controlled
    - Environment variable values containing injection characters

    Severity: CRITICAL

    References:
        - OWASP MCP Top 10: MCP04 — Command Injection
        - CVE-2025-6514: mcp-remote OS command injection
        - https://owasp.org/www-project-top-ten/2017/A1_2017-Injection
    """

    rule_id = "MCPS-004"
    title = "Command Injection Vector Detected"
    owasp_mapping = "MCP04"

    def check(self, server: "ServerConfig") -> list[Finding]:
        """Analyze server command and args for injection vulnerabilities.

        Args:
            server: Parsed server configuration.

        Returns:
            List of findings for each detected injection vector.
        """
        findings: list[Finding] = []

        # Check if command is a shell invocation
        if server.command:
            cmd_base = server.command.strip().lower().split("/")[-1]
            if cmd_base in SHELL_INVOCATION_COMMANDS:
                # Check if -c or /c flag is present in args
                has_shell_flag = any(
                    arg in SHELL_FLAGS for arg in server.args
                )
                if has_shell_flag:
                    # Find the shell string argument (the one after -c)
                    shell_string = ""
                    for i, arg in enumerate(server.args):
                        if arg in SHELL_FLAGS and i + 1 < len(server.args):
                            shell_string = server.args[i + 1]
                            break

                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Shell Invocation with Inline Command String",
                            description=(
                                f"Server '{server.name}' launches via a shell with an "
                                f"inline command string ({server.command} -c '...'). "
                                "This pattern enables command injection if any part of the "
                                "command string is influenced by user input, environment "
                                "variables, or LLM-generated content. An attacker who can "
                                "control any input to this command can execute arbitrary OS commands."
                            ),
                            severity=Severity.CRITICAL,
                            owasp_mcp=self.owasp_mapping,
                            server_name=server.name,
                            location="command + args",
                            detail=(
                                f"Command: {server.command} {' '.join(server.args[:4])}"
                                + (" ..." if len(server.args) > 4 else "")
                            ),
                            remediation=(
                                "Avoid using shell invocation patterns. Instead of "
                                "'sh -c \"cmd arg1 arg2\"', pass the command and its "
                                "arguments as separate array elements: "
                                "['cmd', 'arg1', 'arg2']. This prevents shell "
                                "interpretation of metacharacters and removes the "
                                "injection surface entirely."
                            ),
                            references=[
                                "https://owasp.org/www-project-mcp-top-10/",
                                "https://nvd.nist.gov/vuln/detail/CVE-2025-6514",
                                "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
                            ],
                            metadata={
                                "shell_command": server.command,
                                "shell_string": shell_string,
                            },
                        )
                    )

        # Check each argument for shell metacharacters
        for i, arg in enumerate(server.args):
            for pattern, description in INJECTION_ARGUMENT_PATTERNS:
                if re.search(pattern, arg):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Shell Metacharacter in MCP Server Argument",
                            description=(
                                f"Argument {i} of server '{server.name}' contains "
                                f"a {description}. If this argument is constructed "
                                "from user input or LLM output, it could allow injection "
                                "of arbitrary shell commands."
                            ),
                            severity=Severity.CRITICAL,
                            owasp_mcp=self.owasp_mapping,
                            server_name=server.name,
                            location=f"args[{i}]",
                            detail=f"Suspicious argument: {arg[:100]}",
                            remediation=(
                                "Ensure all arguments are statically defined and do not "
                                "include user-controlled values. If dynamic arguments are "
                                "necessary, validate and sanitize all inputs before "
                                "passing them to the command."
                            ),
                            references=[
                                "https://owasp.org/www-project-mcp-top-10/",
                            ],
                            metadata={"arg_index": i, "arg_value": arg, "pattern": description},
                        )
                    )
                    break  # One finding per arg is enough

        # Check environment variable values for injection characters
        for var_name, var_value in server.env.items():
            if not var_value:
                continue
            for pattern, description in ENV_INJECTION_PATTERNS:
                if re.search(pattern, var_value):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Potential Injection Character in Environment Variable",
                            description=(
                                f"Environment variable {var_name} in server '{server.name}' "
                                f"contains {description}. If this variable is interpolated "
                                "into shell commands by the server, it could enable injection."
                            ),
                            severity=Severity.CRITICAL,
                            owasp_mcp=self.owasp_mapping,
                            server_name=server.name,
                            location=f"env.{var_name}",
                            detail=f"Variable value contains: {description}",
                            remediation=(
                                f"Review how {var_name} is used by the server. If it is "
                                "passed to shell commands, ensure it is properly quoted or "
                                "sanitized. Consider using parameterized execution instead "
                                "of shell string interpolation."
                            ),
                            references=[
                                "https://owasp.org/www-project-mcp-top-10/",
                            ],
                            metadata={"var_name": var_name, "pattern": description},
                        )
                    )
                    break

        return findings
