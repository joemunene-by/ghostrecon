"""Report generation: JSON and self-contained HTML."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .engine import RunReport

_CSS = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body {
  font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, monospace;
  margin: 0; padding: 0; background: #0f1115; color: #e6e6e6;
}
header { background: #161a22; padding: 24px 32px; border-bottom: 1px solid #2a2f3a; }
header h1 { margin: 0 0 4px; font-size: 22px; letter-spacing: 0.5px; }
header .meta { color: #8b93a3; font-size: 13px; }
main { padding: 24px 32px; max-width: 1100px; margin: 0 auto; }
section { margin-bottom: 32px; }
h2 { font-size: 16px; border-bottom: 1px solid #2a2f3a; padding-bottom: 6px; color: #cdd3df; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; }
.card { background: #161a22; border: 1px solid #2a2f3a; border-radius: 8px; padding: 14px 18px; min-width: 120px; }
.card .num { font-size: 26px; font-weight: 600; }
.card .label { font-size: 12px; color: #8b93a3; text-transform: uppercase; letter-spacing: 0.5px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid #232833; vertical-align: top; }
th { color: #8b93a3; font-weight: 600; }
code { background: #1c212b; padding: 1px 5px; border-radius: 4px; font-size: 12px; }
.tag-ok { color: #4ade80; } .tag-fail { color: #f87171; }
.shared { background: #1c212b; border-left: 3px solid #f59e0b; padding: 8px 12px; margin: 6px 0; border-radius: 4px; }
.disclaimer { font-size: 12px; color: #8b93a3; border: 1px dashed #2a2f3a; padding: 12px; border-radius: 6px; }
footer { padding: 16px 32px; color: #6b7280; font-size: 12px; border-top: 1px solid #2a2f3a; }
.empty { color: #6b7280; font-style: italic; }
"""


def write_json(report: RunReport, path: str | Path) -> Path:
    """Write the JSON report and return the path."""
    p = Path(path)
    p.write_text(json.dumps(report.to_dict(), indent=2, sort_keys=False))
    return p


def _esc(value: object) -> str:
    return html.escape(str(value))


def _table(headers: list[str], rows: list[list[str]], empty: str) -> str:
    if not rows:
        return f'<p class="empty">{_esc(empty)}</p>'
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render_html(report: RunReport) -> str:
    """Render a self-contained HTML report with no external assets."""
    data = report.to_dict()
    stats = data["stats"]
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    cards = "".join(
        f'<div class="card"><div class="num">{stats.get(k, 0)}</div>'
        f'<div class="label">{label}</div></div>'
        for k, label in [
            ("subdomain", "Subdomains"),
            ("ip", "IPs"),
            ("url", "URLs"),
            ("mx", "MX"),
            ("ns", "NS"),
            ("edges", "Edges"),
        ]
    )

    collector_rows = [
        [
            f"<code>{_esc(c['name'])}</code>",
            (
                '<span class="tag-ok">ok</span>'
                if c["ok"]
                else f'<span class="tag-fail">failed: {_esc(c["error"])}</span>'
            ),
            str(c["raw_count"]),
            str(c["subdomains"]),
            str(c["resolutions"]),
            str(c["urls"]),
        ]
        for c in data["collectors"]
    ]
    collectors_tbl = _table(
        ["Collector", "Status", "Raw", "Subdomains", "Resolutions", "URLs"],
        collector_rows,
        "No collectors ran.",
    )

    sub_rows = [[f"<code>{_esc(s)}</code>"] for s in data["subdomains"]]
    sub_tbl = _table(["Subdomain"], sub_rows, "No subdomains discovered.")

    ip_rows = [[f"<code>{_esc(ip)}</code>"] for ip in data["ips"]]
    ip_tbl = _table(["IP address"], ip_rows, "No IP addresses resolved.")

    url_rows = [[f"<code>{_esc(u)}</code>"] for u in data["urls"][:500]]
    url_tbl = _table(["Historical URL"], url_rows, "No historical URLs found.")

    txt_rows = [[f"<code>{_esc(t)}</code>"] for t in data["txt_records"]]
    txt_tbl = _table(["TXT record"], txt_rows, "No TXT records found.")

    if data["shared_infrastructure"]:
        shared_html = "".join(
            f'<div class="shared"><strong>{_esc(s["ip"])}</strong> shared by '
            f'{len(s["hosts"])} hosts: '
            + ", ".join(f"<code>{_esc(h)}</code>" for h in s["hosts"])
            + "</div>"
            for s in data["shared_infrastructure"]
        )
    else:
        shared_html = '<p class="empty">No shared infrastructure correlated.</p>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ghostrecon report: {_esc(report.target)}</title>
<style>{_CSS}</style>
</head>
<body>
<header>
  <h1>ghostrecon reconnaissance report</h1>
  <div class="meta">Target: <code>{_esc(report.target)}</code> &middot;
  Generated {generated} &middot; Duration {round(report.duration, 2)}s &middot;
  ghostrecon v{__version__}</div>
</header>
<main>
  <section>
    <p class="disclaimer">This report contains passive open-source intelligence
    gathered from public data sources. It is intended solely for authorized
    security assessments. Ensure you have explicit permission to assess the
    target before acting on these findings.</p>
  </section>
  <section>
    <h2>Summary</h2>
    <div class="cards">{cards}</div>
  </section>
  <section><h2>Collectors</h2>{collectors_tbl}</section>
  <section><h2>Shared infrastructure</h2>{shared_html}</section>
  <section><h2>Subdomains</h2>{sub_tbl}</section>
  <section><h2>IP addresses</h2>{ip_tbl}</section>
  <section><h2>TXT records</h2>{txt_tbl}</section>
  <section><h2>Historical URLs</h2>{url_tbl}</section>
</main>
<footer>Generated by ghostrecon v{__version__}. Passive OSINT for authorized use only.</footer>
</body>
</html>
"""


def write_html(report: RunReport, path: str | Path) -> Path:
    """Write the HTML report and return the path."""
    p = Path(path)
    p.write_text(render_html(report))
    return p
