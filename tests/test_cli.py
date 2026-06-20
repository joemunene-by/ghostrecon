"""CLI tests using Typer's CliRunner with mocked engine output."""

from __future__ import annotations

import time

from typer.testing import CliRunner

from ghostrecon import cli
from ghostrecon.config import Config
from ghostrecon.engine import RunReport
from ghostrecon.graph import EntityGraph

runner = CliRunner()


def test_version():
    result = runner.invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert "ghostrecon" in result.stdout


def test_help():
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    assert "reconnaissance" in result.stdout.lower()


def test_list_collectors():
    result = runner.invoke(cli.app, ["list-collectors"])
    assert result.exit_code == 0
    assert "crtsh" in result.stdout
    assert "wayback" in result.stdout


def test_scan_writes_reports(monkeypatch, tmp_path):
    def fake_run(config: Config, target: str) -> RunReport:
        g = EntityGraph(target)
        g.add_subdomain(f"www.{target}")
        g.add_resolution(f"www.{target}", "1.2.3.4")
        now = time.time()
        return RunReport(
            target=target,
            started_at=now - 1,
            finished_at=now,
            config=config,
            graph=g,
            results=[],
            shared_infra=[],
        )

    monkeypatch.setattr(cli, "run_sync", fake_run)
    out = tmp_path / "reports"
    result = runner.invoke(
        cli.app, ["scan", "example.com", "--out", str(out), "--collectors", "crtsh"]
    )
    assert result.exit_code == 0, result.stdout
    assert (out / "example.com.json").exists()
    assert (out / "example.com.html").exists()
