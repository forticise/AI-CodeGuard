"""Standalone, CSP-hardened HTML report generator."""

from __future__ import annotations

from html import escape
from pathlib import Path

from ai_codeguard.core.models import ScanReport
from ai_codeguard.utils.filesystem import safe_write_text


def _safe_url(url: str | None) -> str | None:
    if not url:
        return None
    stripped = url.strip()
    if stripped.startswith(("https://", "http://")):
        return escape(stripped, quote=True)
    return None


def render_html_report(report: ScanReport) -> str:
    """Render an escaped, self-contained HTML security report with strict CSP."""
    data = report.to_dict()
    project = escape(str(data["project_name"]))
    brand = escape(str(data["brand"]))
    tool_name = escape(str(data["tool_name"]))
    version = escape(str(data["tool_version"]))
    scan_date = escape(str(data["scan_date"]))
    overall = escape(str(data["overall_status"]))
    summary = escape(str(data["summary_statement"]))

    status_class = {
        "NO_ISSUES_DETECTED": "status-ok",
        "REVIEW_REQUIRED": "status-alert",
        "INCOMPLETE": "status-warn",
    }.get(str(data["overall_status"]), "status-warn")

    severity_rows = "".join(
        f"<tr><td>{escape(sev)}</td><td class='num'>{int(count)}</td></tr>"
        for sev, count in data["findings_by_severity"].items()
    )

    module_rows_list: list[str] = []
    for mod in data["module_results"]:
        mod_name = escape(str(mod["display_name"]))
        mod_status = escape(str(mod["status"]).replace("_", " ").upper())
        mod_ver = escape(str(mod["scanner_version"] or "Not detected"))
        mod_count = len(mod.get("findings") or [])
        mod_notes = mod.get("errors") or mod.get("warnings") or []
        notes_html = (
            "<br>".join(escape(str(n)) for n in mod_notes)
            if mod_notes
            else "—"
        )
        hint = mod.get("install_hint")
        if hint:
            notes_html += f"<div class='hint'>{escape(str(hint))}</div>"
        module_rows_list.append(
            f"<tr>"
            f"<td>{mod_name}</td>"
            f"<td>{mod_status}</td>"
            f"<td class='mono'>{mod_ver}</td>"
            f"<td class='num'>{mod_count}</td>"
            f"<td>{notes_html}</td>"
            f"</tr>"
        )
    module_rows = "".join(module_rows_list)

    findings_html_parts: list[str] = []
    for finding in data["findings"]:
        loc_parts = []
        if finding.get("file_path"):
            loc_parts.append(str(finding["file_path"]))
        if finding.get("line_number"):
            loc_parts.append(f"line {finding['line_number']}")
        location = escape(" : ".join(loc_parts)) if loc_parts else "—"

        pkg_html = ""
        if finding.get("package_name"):
            pkg_text = str(finding["package_name"])
            if finding.get("installed_version"):
                pkg_text += f"@{finding['installed_version']}"
            if finding.get("fixed_version"):
                pkg_text += f" (fixed in {finding['fixed_version']})"
            pkg_html = f"<div class='meta'><strong>Package:</strong> {escape(pkg_text)}</div>"

        ref_url = _safe_url(finding.get("vulnerability_reference"))
        ref_html = (
            f"<div class='meta'><strong>Reference:</strong> <a href='{ref_url}' rel='noopener noreferrer' target='_blank'>{ref_url}</a></div>"
            if ref_url
            else ""
        )

        ev = finding.get("redacted_evidence")
        ev_html = (
            f"<pre class='evidence'>{escape(str(ev))}</pre>" if ev else ""
        )

        conf = finding.get("confidence")
        conf_html = f" &middot; Confidence: {escape(str(conf))}" if conf else ""

        findings_html_parts.append(
            f"<article class='finding'>"
            f"<div class='finding-head'>"
            f"<h3>{escape(str(finding['title']))}</h3>"
            f"<span class='sev'>{escape(str(finding['severity']))}</span>"
            f"</div>"
            f"<div class='meta'>{escape(str(finding['scanner']))} &middot; {escape(str(finding['rule_id']))} &middot; {location}{conf_html}</div>"
            f"<p>{escape(str(finding['description']))}</p>"
            f"{pkg_html}{ref_html}{ev_html}"
            f"<div class='remediation'><strong>Remediation:</strong> {escape(str(finding['remediation']))}</div>"
            f"</article>"
        )

    findings_section = (
        "".join(findings_html_parts)
        if findings_html_parts
        else f"<p class='empty'>{summary}</p>"
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">
<title>{brand} {tool_name} Report — {project}</title>
<style>
  :root {{
    color-scheme: light;
    --bg: #f8fafc;
    --surface: #ffffff;
    --ink: #0f172a;
    --muted: #475569;
    --border: #e2e8f0;
    --ok: #15803d;
    --warn: #b45309;
    --alert: #b91c1c;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--ink);
    line-height: 1.5;
    padding: 32px 24px;
  }}
  main {{ max-width: 1040px; margin: 0 auto; }}
  header {{
    border-bottom: 1px solid var(--border);
    padding-bottom: 18px;
    margin-bottom: 24px;
  }}
  .eyebrow {{ font-size: 12px; color: var(--muted); letter-spacing: 0.04em; text-transform: uppercase; }}
  h1 {{ margin: 6px 0 8px; font-size: 26px; font-weight: 700; }}
  h2 {{ margin: 28px 0 12px; font-size: 16px; font-weight: 600; }}
  h3 {{ margin: 0; font-size: 15px; font-weight: 600; }}
  .meta {{ font-size: 13px; color: var(--muted); margin-top: 4px; }}
  .banner {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 16px 20px;
    margin-bottom: 24px;
  }}
  .status-ok {{ color: var(--ok); font-weight: 600; }}
  .status-warn {{ color: var(--warn); font-weight: 600; }}
  .status-alert {{ color: var(--alert); font-weight: 600; }}
  .grid {{ display: grid; grid-template-columns: 2fr 1fr; gap: 20px; }}
  @media (max-width: 780px) {{ .grid {{ grid-template-columns: 1fr; }} }}
  table {{
    width: 100%;
    border-collapse: collapse;
    background: var(--surface);
    border: 1px solid var(--border);
    font-size: 13px;
  }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ font-weight: 600; color: var(--muted); background: #f1f5f9; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
  .hint {{ margin-top: 6px; font-size: 12px; color: var(--muted); }}
  .finding {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 16px 18px;
    margin-bottom: 12px;
  }}
  .finding-head {{ display: flex; justify-content: space-between; align-items: baseline; gap: 16px; }}
  .sev {{ font-size: 12px; font-weight: 600; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--ink); }}
  .evidence {{
    margin: 10px 0;
    padding: 10px 12px;
    background: #f1f5f9;
    border: 1px solid var(--border);
    border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }}
  .remediation {{ font-size: 13px; color: var(--ink); margin-top: 8px; }}
  .empty {{
    background: var(--surface);
    border: 1px solid var(--border);
    padding: 18px;
    font-size: 14px;
    color: var(--muted);
  }}
  footer {{
    margin-top: 32px;
    padding-top: 14px;
    border-top: 1px solid var(--border);
    font-size: 12px;
    color: var(--muted);
  }}
</style>
</head>
<body>
<main>
  <header>
    <div class="eyebrow">{brand} {tool_name} v{version}</div>
    <h1>Security Scan Report: {project}</h1>
    <div class="meta">Scan date: {scan_date} &middot; Total findings: {int(data['total_findings'])}</div>
  </header>

  <section class="banner">
    <div class="{status_class}">{overall}</div>
    <p style="margin:6px 0 0;">{summary}</p>
  </section>

  <div class="grid">
    <section>
      <h2>Check Status</h2>
      <table>
        <thead><tr><th>Module</th><th>Status</th><th>Version</th><th class="num">Findings</th><th>Notes</th></tr></thead>
        <tbody>{module_rows}</tbody>
      </table>
    </section>
    <section>
      <h2>Findings by Severity</h2>
      <table>
        <thead><tr><th>Severity</th><th class="num">Count</th></tr></thead>
        <tbody>{severity_rows}</tbody>
      </table>
    </section>
  </div>

  <section>
    <h2>Findings</h2>
    {findings_section}
  </section>

  <footer>
    AI CodeGuard is a free developer security project by Forticise. Sensitive values are redacted automatically. Absence of findings does not guarantee complete security.
  </footer>
</main>
</body>
</html>
"""


def write_html_report(report: ScanReport, output_path: Path) -> None:
    """Persist a standalone HTML report atomically."""
    safe_write_text(output_path, render_html_report(report))
