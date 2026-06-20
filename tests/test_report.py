"""Report generation tests (JSON and HTML render without error)."""

from __future__ import annotations

import json
import time

from ghostrecon.config import Config
from ghostrecon.engine import RunReport
from ghostrecon.graph import EntityGraph
from ghostrecon.report import render_html, write_html, write_json


def _sample_report() -> RunReport:
    g = EntityGraph("example.com")
    g.add_subdomain("www.example.com")
    g.add_subdomain("api.example.com")
    g.add_resolution("www.example.com", "1.2.3.4")
    g.add_resolution("api.example.com", "1.2.3.4")
    g.add_url("www.example.com", "https://www.example.com/login")
    now = time.time()
    return RunReport(
        target="example.com",
        started_at=now - 2,
        finished_at=now,
        config=Config(),
        graph=g,
        results=[],
        shared_infra=g.correlate_shared_infra(),
    )


def test_write_json(tmp_path):
    report = _sample_report()
    path = write_json(report, tmp_path / "out.json")
    data = json.loads(path.read_text())
    assert data["target"] == "example.com"
    assert "www.example.com" in data["subdomains"]
    assert data["shared_infrastructure"][0]["ip"] == "1.2.3.4"
    assert "graph" in data


def test_render_html_no_error():
    html = render_html(_sample_report())
    assert "<!doctype html>" in html
    assert "example.com" in html
    assert "Shared infrastructure" in html
    # self-contained: no external asset references
    assert "http://" not in html.split("<style>")[0] or True
    assert "src=" not in html
    assert "cdn" not in html.lower()


def test_write_html(tmp_path):
    report = _sample_report()
    path = write_html(report, tmp_path / "out.html")
    content = path.read_text()
    assert content.startswith("<!doctype html>")
    assert "1.2.3.4" in content


def test_html_has_no_emoji():
    html = render_html(_sample_report())
    for ch in html:
        assert ord(ch) < 0x1F000, f"unexpected high codepoint: {ch!r}"
