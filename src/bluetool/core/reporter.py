"""Report generation — JSON and HTML output from scan results."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Template

from .normalizer import ScanReport

HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BlueTool Report — {{ report.target }}</title>
<style>
  :root {
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #e6edf3; --muted: #8b949e;
    --red: #f85149; --orange: #d29922; --yellow: #e3b341;
    --green: #3fb950; --blue: #58a6ff; --purple: #bc8cff;
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif;
         background: var(--bg); color: var(--text); padding: 2rem; }
  .container { max-width: 1200px; margin: 0 auto; }
  h1 { font-size: 1.8rem; margin-bottom: 0.5rem; }
  .meta { color: var(--muted); margin-bottom: 2rem; font-size: 0.9rem; }
  .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
              gap: 1rem; margin-bottom: 2rem; }
  .card { background: var(--surface); border: 1px solid var(--border);
          border-radius: 8px; padding: 1.2rem; text-align: center; }
  .card .count { font-size: 2rem; font-weight: 700; }
  .card .label { color: var(--muted); font-size: 0.85rem; text-transform: uppercase; }
  .sev-critical .count { color: var(--red); }
  .sev-high .count { color: var(--orange); }
  .sev-medium .count { color: var(--yellow); }
  .sev-low .count { color: var(--blue); }
  .sev-info .count { color: var(--muted); }
  table { width: 100%; border-collapse: collapse; margin-bottom: 2rem; }
  th, td { text-align: left; padding: 0.75rem 1rem; border-bottom: 1px solid var(--border); }
  th { background: var(--surface); color: var(--muted); font-size: 0.8rem;
       text-transform: uppercase; letter-spacing: 0.05em; }
  tr:hover { background: var(--surface); }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px;
           font-size: 0.75rem; font-weight: 600; }
  .badge-critical { background: #f8514933; color: var(--red); }
  .badge-high { background: #d2992233; color: var(--orange); }
  .badge-medium { background: #e3b34133; color: var(--yellow); }
  .badge-low { background: #58a6ff33; color: var(--blue); }
  .badge-info { background: #8b949e33; color: var(--muted); }
  .tool-tag { background: var(--surface); border: 1px solid var(--border);
              padding: 2px 6px; border-radius: 4px; font-size: 0.75rem; }
  .footer { color: var(--muted); font-size: 0.8rem; margin-top: 2rem;
            padding-top: 1rem; border-top: 1px solid var(--border); }
  .mitre { font-size: 0.75rem; color: var(--purple); }
  .errors { background: #f8514911; border: 1px solid #f8514933;
            border-radius: 8px; padding: 1rem; margin-bottom: 2rem; }
  .errors h3 { color: var(--red); margin-bottom: 0.5rem; }
  .errors li { color: var(--muted); font-size: 0.85rem; margin-left: 1rem; }
</style>
</head>
<body>
<div class="container">
  <h1>BlueTool Report</h1>
  <div class="meta">
    Target: <strong>{{ report.target }}</strong> |
    Modules: {{ report.modules_run | join(', ') }} |
    Generated: {{ report.started_at }}
  </div>

  <div class="summary">
    <div class="card">
      <div class="count">{{ report.summary.total_findings }}</div>
      <div class="label">Total Findings</div>
    </div>
    {% for sev, count in report.summary.by_severity.items() %}
    <div class="card sev-{{ sev }}">
      <div class="count">{{ count }}</div>
      <div class="label">{{ sev }}</div>
    </div>
    {% endfor %}
  </div>

  {% if report.errors %}
  <div class="errors">
    <h3>Errors</h3>
    <ul>
      {% for err in report.errors %}
      <li>{{ err }}</li>
      {% endfor %}
    </ul>
  </div>
  {% endif %}

  {% if report.findings %}
  <table>
    <thead>
      <tr>
        <th>Severity</th>
        <th>Tool</th>
        <th>Type</th>
        <th>Title</th>
        <th>Source</th>
        <th>MITRE</th>
      </tr>
    </thead>
    <tbody>
      {% for f in report.findings %}
      <tr>
        <td><span class="badge badge-{{ f.severity }}">{{ f.severity }}</span></td>
        <td><span class="tool-tag">{{ f.tool }}</span></td>
        <td>{{ f.finding_type }}</td>
        <td>{{ f.title }}<br><small style="color:var(--muted)">{{ f.description[:120] }}</small></td>
        <td style="font-size:0.8rem">{{ f.source_file }}</td>
        <td class="mitre">{{ f.mitre_attack | join(', ') if f.mitre_attack else '-' }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <div class="card" style="text-align:center;padding:3rem;">
    <div class="count" style="color:var(--green);">Clean</div>
    <div class="label">No findings detected</div>
  </div>
  {% endif %}

  {% if report.tool_versions %}
  <h3 style="margin-bottom:0.5rem;font-size:1rem;">Tool Versions</h3>
  <table>
    <thead><tr><th>Tool</th><th>Version</th></tr></thead>
    <tbody>
      {% for tool, ver in report.tool_versions.items() %}
      <tr><td>{{ tool }}</td><td>{{ ver }}</td></tr>
      {% endfor %}
    </tbody>
  </table>
  {% endif %}

  <div class="footer">
    Generated by <strong>BlueTool v0.1.0</strong> — Unified Blue Team CLI
  </div>
</div>
</body>
</html>
"""


def write_json_report(report: ScanReport, output_path: Path) -> Path:
    """Write the report as JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.to_json())
    return output_path


def write_html_report(report: ScanReport, output_path: Path) -> Path:
    """Render and write the report as HTML."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    template = Template(HTML_TEMPLATE)
    html = template.render(report=report.to_dict())
    output_path.write_text(html)
    return output_path


def generate_reports(report: ScanReport, output_dir: str | Path) -> dict[str, Path]:
    """Generate both JSON and HTML reports."""
    out = Path(output_dir)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    target_slug = report.target.replace("/", "_").replace("\\", "_").replace(":", "")
    base = f"bluetool_{target_slug}_{ts}"
    return {
        "json": write_json_report(report, out / f"{base}.json"),
        "html": write_html_report(report, out / f"{base}.html"),
    }
