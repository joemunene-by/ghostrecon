# Changelog

All notable changes to this project are documented here. The format is based on
Keep a Changelog, and this project adheres to Semantic Versioning.

## [0.1.0] - 2026-06-20

### Added

- Initial release of ghostrecon, a passive OSINT reconnaissance framework.
- Async modular collector architecture built on httpx and asyncio.
- Passive collectors:
  - crt.sh certificate transparency to subdomain enumeration.
  - DNS records (A, AAAA, MX, NS, TXT) via dnspython.
  - Wayback Machine CDX historical URL collection.
  - Subdomain resolution to IP addresses.
- Typed entity graph (networkx) with domain, subdomain, IP, URL, MX, NS nodes.
- Correlation step that flags shared infrastructure by grouping hosts on a
  common resolved IP.
- JSON and self-contained HTML reporting with no external assets.
- Typer-based CLI with rich console output, YAML config support, retries with
  exponential backoff, rate limiting, and per-collector failure isolation.
- Offline test suite covering parsers, the entity graph, the engine, reporting,
  and the CLI.
