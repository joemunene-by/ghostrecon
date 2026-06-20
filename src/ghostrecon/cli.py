"""Command-line interface for ghostrecon."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import DEFAULT_COLLECTORS, Config
from .engine import RunReport, run_sync
from .logging_utils import setup_logging
from .report import write_html, write_json

app = typer.Typer(
    add_completion=False,
    help="Passive OSINT reconnaissance framework for authorized security assessments.",
    no_args_is_help=True,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"ghostrecon {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the version and exit.",
    ),
) -> None:
    """ghostrecon entry point."""


def _build_config(
    target: str,
    config_file: Path | None,
    timeout: float | None,
    concurrency: int | None,
    retries: int | None,
    rate_limit: float | None,
    collectors: str | None,
    wayback_limit: int | None,
    verbose: bool,
) -> Config:
    if config_file is not None:
        cfg = Config.from_yaml(config_file)
    else:
        cfg = Config()
    enabled = None
    if collectors:
        enabled = [c.strip() for c in collectors.split(",") if c.strip()]
    cfg = cfg.merge_cli(
        timeout=timeout,
        concurrency=concurrency,
        retries=retries,
        rate_limit=rate_limit,
        enabled_collectors=enabled,
        wayback_limit=wayback_limit,
        verbose=verbose or None,
    )
    cfg.target = target
    return cfg


def _print_summary(report: RunReport) -> None:
    stats = report.graph.stats()
    table = Table(title=f"ghostrecon summary: {report.target}", show_header=True)
    table.add_column("Metric")
    table.add_column("Count", justify="right")
    for label, key in [
        ("Subdomains", "subdomain"),
        ("IP addresses", "ip"),
        ("URLs", "url"),
        ("MX records", "mx"),
        ("NS records", "ns"),
        ("Graph edges", "edges"),
    ]:
        table.add_row(label, str(stats.get(key, 0)))
    console.print(table)

    ctable = Table(title="Collectors", show_header=True)
    ctable.add_column("Name")
    ctable.add_column("Status")
    ctable.add_column("Findings", justify="right")
    for r in report.results:
        status = "ok" if r.ok else f"failed: {r.error}"
        findings = len(r.subdomains) + len(r.resolutions) + len(r.urls)
        ctable.add_row(r.name, status, str(findings))
    console.print(ctable)

    if report.shared_infra:
        stable = Table(title="Shared infrastructure", show_header=True)
        stable.add_column("IP")
        stable.add_column("Hosts")
        for s in report.shared_infra:
            stable.add_row(s.ip, ", ".join(s.hosts))
        console.print(stable)


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target domain, e.g. example.com"),
    config_file: Path | None = typer.Option(
        None, "--config", "-c", help="YAML config file."
    ),
    out_dir: Path = typer.Option(
        Path("./ghostrecon-output"),
        "--out",
        "-o",
        help="Directory for JSON and HTML reports.",
    ),
    collectors: str | None = typer.Option(
        None,
        "--collectors",
        help=f"Comma-separated collectors to enable. Default: {','.join(DEFAULT_COLLECTORS)}",
    ),
    timeout: float | None = typer.Option(None, "--timeout", help="Per-request timeout (s)."),
    concurrency: int | None = typer.Option(
        None, "--concurrency", help="Max concurrent operations."
    ),
    retries: int | None = typer.Option(None, "--retries", help="Retries per request."),
    rate_limit: float | None = typer.Option(
        None, "--rate-limit", help="Min seconds between requests per collector."
    ),
    wayback_limit: int | None = typer.Option(
        None, "--wayback-limit", help="Max Wayback URLs to fetch."
    ),
    json_only: bool = typer.Option(False, "--json-only", help="Skip HTML report."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose logging."),
) -> None:
    """Run a passive reconnaissance scan against TARGET."""
    cfg = _build_config(
        target,
        config_file,
        timeout,
        concurrency,
        retries,
        rate_limit,
        collectors,
        wayback_limit,
        verbose,
    )
    setup_logging(cfg.verbose)
    console.print(
        f"[bold]ghostrecon[/bold] v{__version__} scanning [cyan]{target}[/cyan] "
        f"with collectors: {', '.join(cfg.enabled_collectors)}"
    )

    report = run_sync(cfg, target)

    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = write_json(report, out_dir / f"{target}.json")
    console.print(f"JSON report written to [green]{json_path}[/green]")
    if not json_only:
        html_path = write_html(report, out_dir / f"{target}.html")
        console.print(f"HTML report written to [green]{html_path}[/green]")

    _print_summary(report)


@app.command(name="list-collectors")
def list_collectors() -> None:
    """List available collectors."""
    from .collectors import REGISTRY

    table = Table(title="Available collectors")
    table.add_column("Name")
    table.add_column("Class")
    for name, cls in REGISTRY.items():
        table.add_row(name, cls.__name__)
    console.print(table)


if __name__ == "__main__":
    app()
