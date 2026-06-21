<p align="center">
  <img src="assets/logo.svg" width="120" height="120" alt="ghostrecon logo">
</p>

<h1 align="center">ghostrecon</h1>

<!-- ghostsuite-badges -->
<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+"></a>
  <a href="https://github.com/joemunene-by/ghostsuite"><img src="https://img.shields.io/badge/part%20of-GhostSuite-6f42c1" alt="Part of GhostSuite"></a>
</p>
<!-- /ghostsuite-badges -->

Passive OSINT reconnaissance framework for authorized security assessments.

ghostrecon takes a target domain, runs a set of async modular collectors against
public and passive data sources, builds a typed entity graph of what it finds,
correlates the results, and emits both JSON and a self-contained HTML report.
It performs passive collection only: it queries public datasets and DNS, it does
not actively scan, brute force, or exploit the target.

## Authorized use and legal disclaimer

ghostrecon is intended solely for authorized security assessments, research, and
defensive work on assets you own or have explicit, written permission to test.
Reconnaissance against systems without authorization may violate computer misuse
and privacy laws. You are responsible for ensuring your use is lawful and
authorized. The author provides this software with no warranty and accepts no
liability for misuse. See LICENSE for details.

## Features

- Async, modular collector architecture (httpx + asyncio).
- Passive collectors that require no API keys.
- Typed entity graph with correlation of shared infrastructure.
- JSON and self-contained HTML reports (no external assets, no tracking).
- Configurable via CLI flags or a YAML file.
- Robust by design: per-request timeouts, retries with exponential backoff,
  optional rate limiting, and isolation so one failing collector cannot crash a
  run.

## Collectors

| Name      | Source                                  | Output                          |
|-----------|-----------------------------------------|---------------------------------|
| `crtsh`   | crt.sh certificate transparency logs    | Subdomains                      |
| `dns`     | System DNS resolver (dnspython)         | A, AAAA, MX, NS, TXT records    |
| `wayback` | Internet Archive Wayback CDX API        | Historical URLs and paths       |
| `resolve` | System DNS resolver                     | Resolves discovered hosts to IPs|

Collectors are pluggable. A new source is added by subclassing
`ghostrecon.collectors.base.BaseCollector`, implementing an async `collect`
method plus a pure `parse` method, and registering it in
`ghostrecon.collectors.REGISTRY`.

## Install

Python 3.11 or newer is required.

```
git clone https://github.com/joemunene-by/ghostrecon.git
cd ghostrecon
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

## Quickstart

```
ghostrecon scan example.com
```

This writes `ghostrecon-output/example.com.json` and
`ghostrecon-output/example.com.html`, then prints a summary:

```
ghostrecon v0.1.0 scanning example.com with collectors: crtsh, dns, wayback, resolve
JSON report written to ghostrecon-output/example.com.json
HTML report written to ghostrecon-output/example.com.html

      ghostrecon summary: example.com
  Metric          Count
  Subdomains         14
  IP addresses        6
  URLs              132
  MX records          2
  NS records          4
  Graph edges       210
```

Common options:

```
ghostrecon scan example.com --collectors crtsh,dns --json-only -v
ghostrecon scan example.com --config ghostrecon.example.yaml --out ./reports
ghostrecon list-collectors
ghostrecon --version
```

| Flag             | Description                                       |
|------------------|---------------------------------------------------|
| `--collectors`   | Comma-separated collectors to enable              |
| `--config, -c`   | YAML config file (CLI flags override its values)  |
| `--out, -o`      | Output directory for reports                      |
| `--timeout`      | Per-request timeout in seconds                    |
| `--concurrency`  | Maximum concurrent operations                     |
| `--retries`      | Retries per request                               |
| `--rate-limit`   | Minimum seconds between requests per collector    |
| `--wayback-limit`| Maximum Wayback URLs to fetch                     |
| `--json-only`    | Skip the HTML report                              |
| `--verbose, -v`  | Verbose logging                                   |

## Architecture

```
cli.py        Typer CLI, rich output, flag and YAML config wiring
config.py     Config dataclass with YAML and CLI merge
engine.py     Orchestrates collectors, builds the graph, correlates
collectors/   BaseCollector plus crtsh, dns, wayback, resolve
graph.py      Typed networkx entity graph and correlation
report.py     JSON and self-contained HTML report writers
```

The engine runs discovery collectors concurrently with `asyncio.gather`, feeds
the discovered hosts into the resolution collector, ingests every result into
the entity graph, then runs the correlation pass before reporting. The graph
holds typed nodes (domain, subdomain, IP, URL, MX, NS) and typed edges
(`has_subdomain`, `resolves_to`, `has_url`, `has_mx`, `has_ns`). Correlation
groups hosts that resolve to a shared IP and flags them as shared
infrastructure.

## Development

```
pip install -e ".[dev]"
ruff check .
pytest
```

The test suite is fully offline. Network collectors are exercised with mocked
HTTP responses (pytest-httpx) and a mocked DNS resolver, so no live calls are
made.

## Roadmap

- Additional passive sources (Common Crawl URL index, RDAP, ASN lookups).
- Reverse DNS and PTR enrichment for discovered IPs.
- Graph export to GraphML and DOT for visualization tools.
- Optional diffing between two scans of the same target.
- Pluggable output sinks (stdout JSON lines, webhook).

## License

MIT. See LICENSE.

---

<sub>Part of <a href="https://github.com/joemunene-by/ghostsuite">ghostsuite</a>: eleven open-source security tools, one ghost.</sub>
