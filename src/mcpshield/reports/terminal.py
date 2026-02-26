"""Rich terminal output renderer for MCPShield scan results."""

from __future__ import annotations

from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from mcpshield.scanner.finding import Finding, ScanResult
from mcpshield.utils.severity import Severity, SecurityRating, rating_color


_SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold yellow",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim white",
}

_SEVERITY_LABELS: dict[Severity, str] = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH    ",
    Severity.MEDIUM: "MEDIUM  ",
    Severity.LOW: "LOW     ",
    Severity.INFO: "INFO    ",
}


def render_scan_result(
    result: ScanResult,
    console: Optional[Console] = None,
    show_remediation: bool = True,
) -> None:
    """Render a full scan result to the terminal using Rich formatting.

    Args:
        result: ScanResult to display.
        console: Rich Console to write to. Defaults to stdout.
        show_remediation: Whether to include remediation guidance in output.
    """
    if console is None:
        console = Console()

    # Header banner
    console.print()
    console.print(
        Panel(
            Text.assemble(
                Text("MCPShield", style="bold white"),
                Text(" v0.1.0\n", style="dim white"),
                Text("MCP Server Security Scanner", style="dim cyan"),
                justify="center",
            ),
            style="bold blue",
            expand=False,
        )
    )

    # Config info
    console.print(f"\n[dim]Scanning:[/dim] [bold]{result.config_path}[/bold]")
    console.print(
        f"[dim]Found[/dim] [bold]{result.servers_found}[/bold] "
        f"[dim]MCP server(s) configured[/dim]\n"
    )

    if not result.findings:
        console.print(Rule(style="green"))
        console.print("\n[bold green]No security issues found.[/bold green]\n")
        _render_summary(result, console)
        return

    console.print(Rule(style="dim"))

    for finding in result.sorted_findings():
        _render_finding(finding, console, show_remediation)

    console.print(Rule(style="dim"))
    _render_summary(result, console)


def _render_finding(
    finding: Finding,
    console: Console,
    show_remediation: bool,
) -> None:
    """Render a single finding to the terminal.

    Args:
        finding: Finding to display.
        console: Rich Console instance.
        show_remediation: Whether to print the remediation guidance.
    """
    color = _SEVERITY_COLORS.get(finding.severity, "white")
    label = _SEVERITY_LABELS.get(finding.severity, finding.severity.value)

    console.print()
    console.print(
        Text.assemble(
            Text(f"[{label}]  ", style=color),
            Text(f"{finding.rule_id}: ", style="bold"),
            Text(finding.title, style="bold"),
        )
    )

    if finding.server_name:
        console.print(f"   [dim]Server:[/dim]   {finding.server_name}")
    if finding.location:
        console.print(f"   [dim]Location:[/dim] {finding.location}")
    if finding.detail:
        console.print(f"   [dim]Detail:[/dim]   {finding.detail}")

    if show_remediation and finding.remediation:
        _print_wrapped(console, "Fix:", finding.remediation, indent=14)

    if finding.owasp_mcp:
        console.print(f"   [dim]Ref:[/dim]      OWASP {finding.owasp_mcp}")

    console.print()


def _print_wrapped(
    console: Console,
    label: str,
    text: str,
    indent: int = 14,
    max_width: int = 100,
) -> None:
    """Print a labeled multi-line text block with consistent indentation.

    Args:
        console: Console to print to.
        label: Label prefix for the first line.
        text: Text content to wrap.
        indent: Number of spaces for continuation lines.
        max_width: Maximum line length before wrapping.
    """
    import textwrap

    prefix = f"   [dim]{label}[/dim]"
    pad = " " * indent
    lines = textwrap.wrap(text, width=max_width - indent)

    if not lines:
        return

    console.print(f"{prefix} {lines[0]}")
    for line in lines[1:]:
        console.print(f"{pad}{line}")


def _render_summary(result: ScanResult, console: Console) -> None:
    """Render the summary table and security score.

    Args:
        result: ScanResult with score and finding counts.
        console: Console instance.
    """
    console.print()

    # Counts line
    parts: list[Text] = []
    counts = [
        (result.critical_count(), "bold red", "Critical"),
        (result.high_count(), "bold yellow", "High"),
        (result.medium_count(), "yellow", "Medium"),
        (result.low_count(), "cyan", "Low"),
    ]
    for count, color, label in counts:
        if count > 0:
            parts.append(Text(f"{count} {label}", style=color))

    if parts:
        summary_text = Text("  ")
        for i, part in enumerate(parts):
            summary_text.append_text(part)
            if i < len(parts) - 1:
                summary_text.append("  |  ", style="dim")
        console.print(summary_text)
    else:
        console.print(Text("  No issues found", style="bold green"))

    # Score
    rating = SecurityRating(result.rating)
    color = rating_color(rating)
    console.print(
        Text.assemble(
            Text("  Score:   ", style="dim"),
            Text(f"{result.score}/100", style="bold"),
            Text(f"  ({result.rating})", style=color),
        )
    )
    console.print()


def render_findings_table(
    result: ScanResult,
    console: Optional[Console] = None,
) -> None:
    """Render findings as a compact table view.

    Args:
        result: ScanResult to tabulate.
        console: Rich Console to use.
    """
    if console is None:
        console = Console()

    table = Table(
        show_header=True,
        header_style="bold",
        box=None,
        padding=(0, 1),
    )
    table.add_column("ID", style="dim", width=12)
    table.add_column("Severity", width=10)
    table.add_column("Server", width=20)
    table.add_column("Finding", ratio=1)

    for finding in result.sorted_findings():
        color = _SEVERITY_COLORS.get(finding.severity, "white")
        table.add_row(
            finding.rule_id,
            Text(finding.severity.value, style=color),
            finding.server_name or "-",
            finding.title,
        )

    console.print(table)
