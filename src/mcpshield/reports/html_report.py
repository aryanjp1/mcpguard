"""Standalone HTML report generator for MCPShield scan results.

Generates a single self-contained HTML file with inline CSS and JavaScript.
No external dependencies — the file can be shared, opened offline, and
viewed in any modern browser.
"""

from __future__ import annotations

from pathlib import Path

from mcpshield.scanner.finding import Finding, ScanResult
from mcpshield.utils.severity import Severity


_SEVERITY_CSS_CLASS: dict[Severity, str] = {
    Severity.CRITICAL: "sev-critical",
    Severity.HIGH: "sev-high",
    Severity.MEDIUM: "sev-medium",
    Severity.LOW: "sev-low",
    Severity.INFO: "sev-info",
}

_SEVERITY_HEX: dict[Severity, str] = {
    Severity.CRITICAL: "#e53e3e",
    Severity.HIGH: "#dd6b20",
    Severity.MEDIUM: "#d69e2e",
    Severity.LOW: "#38b2ac",
    Severity.INFO: "#718096",
}


def generate_html_report(result: ScanResult) -> str:
    """Generate a standalone HTML report string.

    Args:
        result: ScanResult to render.

    Returns:
        Complete HTML string with inline CSS and JS.
    """
    findings_html = "\n".join(
        _finding_card(f) for f in result.sorted_findings()
    )

    score_color = _score_color(result.score)
    no_findings_html = (
        '<div class="no-findings">No security issues found. Configuration looks good.</div>'
        if not result.findings
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MCPShield Security Report</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
         background: #0f1117; color: #e2e8f0; line-height: 1.6; }}
  .container {{ max-width: 960px; margin: 0 auto; padding: 24px; }}
  header {{ border-bottom: 1px solid #2d3748; padding-bottom: 24px; margin-bottom: 32px; }}
  header h1 {{ font-size: 1.75rem; font-weight: 700; color: #fff; }}
  header p {{ color: #718096; margin-top: 4px; }}
  .meta {{ display: flex; gap: 24px; margin-top: 16px; flex-wrap: wrap; }}
  .meta-item {{ color: #a0aec0; font-size: 0.875rem; }}
  .meta-item strong {{ color: #e2e8f0; }}
  .score-card {{ background: #1a202c; border: 1px solid #2d3748; border-radius: 12px;
                padding: 24px; margin-bottom: 32px; display: flex; align-items: center;
                gap: 24px; flex-wrap: wrap; }}
  .score-circle {{ width: 80px; height: 80px; border-radius: 50%; display: flex;
                   align-items: center; justify-content: center; font-size: 1.5rem;
                   font-weight: 700; border: 3px solid {score_color}; color: {score_color}; }}
  .score-details h2 {{ font-size: 1.125rem; color: #fff; }}
  .score-details p {{ color: #718096; font-size: 0.875rem; }}
  .badges {{ display: flex; gap: 8px; margin-top: 8px; flex-wrap: wrap; }}
  .badge {{ padding: 2px 10px; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; }}
  .badge-critical {{ background: #742a2a; color: #fed7d7; }}
  .badge-high {{ background: #7b341e; color: #feebc8; }}
  .badge-medium {{ background: #744210; color: #fefcbf; }}
  .badge-low {{ background: #1d4044; color: #b2f5ea; }}
  .section-title {{ font-size: 1rem; font-weight: 600; color: #a0aec0;
                    text-transform: uppercase; letter-spacing: 0.05em;
                    margin-bottom: 16px; }}
  .finding-card {{ background: #1a202c; border: 1px solid #2d3748; border-radius: 8px;
                   margin-bottom: 16px; overflow: hidden; }}
  .finding-header {{ padding: 16px 20px; cursor: pointer; display: flex;
                     align-items: center; gap: 12px; user-select: none; }}
  .finding-header:hover {{ background: #2d3748; }}
  .sev-pill {{ padding: 2px 10px; border-radius: 4px; font-size: 0.75rem;
               font-weight: 700; min-width: 76px; text-align: center; }}
  .sev-critical {{ background: #742a2a; color: #fc8181; }}
  .sev-high {{ background: #7b341e; color: #f6ad55; }}
  .sev-medium {{ background: #744210; color: #f6e05e; }}
  .sev-low {{ background: #1d4044; color: #81e6d9; }}
  .sev-info {{ background: #2d3748; color: #a0aec0; }}
  .finding-title {{ font-weight: 600; color: #e2e8f0; flex: 1; }}
  .finding-ruleid {{ color: #718096; font-size: 0.8rem; font-family: monospace; }}
  .finding-body {{ padding: 0 20px 20px; display: none; }}
  .finding-body.open {{ display: block; }}
  .finding-field {{ margin-top: 12px; }}
  .finding-field label {{ font-size: 0.75rem; text-transform: uppercase;
                          color: #718096; font-weight: 600; letter-spacing: 0.05em; }}
  .finding-field p {{ color: #e2e8f0; margin-top: 4px; font-size: 0.875rem; }}
  .code {{ font-family: monospace; background: #2d3748; padding: 2px 6px;
           border-radius: 3px; font-size: 0.8rem; }}
  .remediation {{ background: #1c3444; border-left: 3px solid #4299e1;
                  padding: 12px 16px; border-radius: 0 4px 4px 0; margin-top: 12px; }}
  .refs {{ margin-top: 12px; }}
  .refs a {{ color: #63b3ed; font-size: 0.8rem; text-decoration: none; }}
  .refs a:hover {{ text-decoration: underline; }}
  .no-findings {{ background: #1a202c; border: 1px solid #276749; color: #68d391;
                  padding: 24px; border-radius: 8px; text-align: center;
                  font-size: 1rem; }}
  footer {{ margin-top: 48px; padding-top: 24px; border-top: 1px solid #2d3748;
            color: #718096; font-size: 0.8rem; text-align: center; }}
  .toggle-icon {{ color: #718096; font-size: 0.75rem; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>MCPShield Security Report</h1>
    <p>MCP Server Configuration Security Scan</p>
    <div class="meta">
      <span class="meta-item"><strong>Config:</strong> {_esc(result.config_path)}</span>
      <span class="meta-item"><strong>Servers scanned:</strong> {result.servers_found}</span>
      <span class="meta-item"><strong>Scan time:</strong> {result.scan_time}</span>
      <span class="meta-item"><strong>Total findings:</strong> {len(result.findings)}</span>
    </div>
  </header>

  <div class="score-card">
    <div class="score-circle">{result.score}</div>
    <div class="score-details">
      <h2>Security Score: {result.rating}</h2>
      <p>Based on {len(result.findings)} finding(s) across {result.servers_found} server(s)</p>
      <div class="badges">
        {_badge_html(result.critical_count(), "critical", "Critical")}
        {_badge_html(result.high_count(), "high", "High")}
        {_badge_html(result.medium_count(), "medium", "Medium")}
        {_badge_html(result.low_count(), "low", "Low")}
      </div>
    </div>
  </div>

  <div class="section-title">Findings</div>

  {no_findings_html}
  {findings_html}

  <footer>
    Generated by <strong>MCPShield</strong> v0.1.0 &mdash;
    <a href="https://github.com/aryanjp1/mcpshield" style="color: #63b3ed;">github.com/aryanjp1/mcpshield</a>
  </footer>
</div>

<script>
  document.querySelectorAll('.finding-header').forEach(function(header) {{
    header.addEventListener('click', function() {{
      var body = this.nextElementSibling;
      var icon = this.querySelector('.toggle-icon');
      body.classList.toggle('open');
      icon.textContent = body.classList.contains('open') ? '[-]' : '[+]';
    }});
  }});
</script>
</body>
</html>"""


def _finding_card(finding: Finding) -> str:
    """Generate an HTML card for a single finding.

    Args:
        finding: Finding to render.

    Returns:
        HTML string for the finding card.
    """
    sev_class = _SEVERITY_CSS_CLASS.get(finding.severity, "sev-info")
    refs_html = ""
    if finding.references:
        links = " &nbsp;|&nbsp; ".join(
            f'<a href="{_esc(r)}" target="_blank">{_esc(r)}</a>'
            for r in finding.references
        )
        refs_html = f'<div class="refs">{links}</div>'

    remediation_html = ""
    if finding.remediation:
        remediation_html = f"""
        <div class="finding-field">
          <label>Remediation</label>
          <div class="remediation"><p>{_esc(finding.remediation)}</p></div>
        </div>"""

    return f"""
<div class="finding-card">
  <div class="finding-header">
    <span class="sev-pill {sev_class}">{finding.severity.value}</span>
    <span class="finding-title">{_esc(finding.title)}</span>
    <span class="finding-ruleid">{finding.rule_id}</span>
    <span class="toggle-icon">[+]</span>
  </div>
  <div class="finding-body">
    <div class="finding-field">
      <label>Description</label>
      <p>{_esc(finding.description)}</p>
    </div>
    {f'<div class="finding-field"><label>Server</label><p><span class="code">{_esc(finding.server_name)}</span></p></div>' if finding.server_name else ''}
    {f'<div class="finding-field"><label>Location</label><p><span class="code">{_esc(finding.location)}</span></p></div>' if finding.location else ''}
    {f'<div class="finding-field"><label>Detail</label><p>{_esc(finding.detail)}</p></div>' if finding.detail else ''}
    {remediation_html}
    {f'<div class="finding-field"><label>OWASP MCP</label><p>{_esc(finding.owasp_mcp)}</p></div>' if finding.owasp_mcp else ''}
    {refs_html}
  </div>
</div>"""


def _badge_html(count: int, css_suffix: str, label: str) -> str:
    """Generate a badge HTML element if count > 0.

    Args:
        count: Number to display.
        css_suffix: CSS class suffix for the badge color.
        label: Label text.

    Returns:
        HTML badge string or empty string if count is 0.
    """
    if count == 0:
        return ""
    return f'<span class="badge badge-{css_suffix}">{count} {label}</span>'


def _score_color(score: int) -> str:
    """Return the hex color for a given score.

    Args:
        score: Integer score 0-100.

    Returns:
        Hex color string.
    """
    if score >= 90:
        return "#68d391"
    elif score >= 70:
        return "#f6e05e"
    elif score >= 50:
        return "#f6ad55"
    else:
        return "#fc8181"


def _esc(text: str) -> str:
    """HTML-escape a string to prevent XSS in the report.

    Args:
        text: Raw string.

    Returns:
        HTML-escaped string.
    """
    return (
        text
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


def write_html_report(result: ScanResult, output_path: Path) -> None:
    """Write an HTML report to a file.

    Args:
        result: ScanResult to render.
        output_path: File path to write the HTML file to.
    """
    html = generate_html_report(result)
    output_path.write_text(html, encoding="utf-8")
