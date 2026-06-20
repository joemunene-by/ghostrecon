"""Subdomain resolution collector.

Resolves a set of already-discovered subdomains to their A/AAAA addresses.
This collector is dependency-aware: it consumes subdomains found by earlier
collectors (for example crt.sh) via the orchestrator.
"""

from __future__ import annotations

import asyncio

import dns.resolver
import httpx

from .base import BaseCollector, CollectorResult


class ResolveCollector(BaseCollector):
    name = "resolve"

    def __init__(self, config, hosts: list[str] | None = None) -> None:
        super().__init__(config)
        self.hosts: list[str] = hosts or []

    def set_hosts(self, hosts: list[str]) -> None:
        """Provide the hosts to resolve (typically from prior collectors)."""
        self.hosts = sorted(set(hosts))

    async def collect(self, target: str, client: httpx.AsyncClient) -> CollectorResult:
        hosts = self.hosts or [target]
        sem = asyncio.Semaphore(self.config.concurrency)

        async def resolve_one(host: str) -> list[tuple[str, str]]:
            async with sem:
                return await asyncio.to_thread(self._resolve_host, host)

        batches = await asyncio.gather(*(resolve_one(h) for h in hosts))
        result = CollectorResult(name=self.name)
        for pairs in batches:
            result.resolutions.extend(pairs)
        result.raw_count = len(result.resolutions)
        result.resolutions.sort()
        return result

    def _resolve_host(self, host: str) -> list[tuple[str, str]]:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = self.config.timeout
        resolver.timeout = self.config.timeout
        host = host.lower().strip(".")
        pairs: list[tuple[str, str]] = []
        for rtype in ("A", "AAAA"):
            try:
                answers = resolver.resolve(host, rtype)
            except Exception:  # noqa: BLE001 - record may not exist
                continue
            for rdata in answers:
                pairs.append((host, rdata.to_text()))
        return pairs
