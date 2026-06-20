"""Reconnaissance engine: orchestrates collectors and builds the entity graph."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from .collectors import REGISTRY, BaseCollector, CollectorResult
from .collectors.resolve import ResolveCollector
from .config import Config
from .graph import EntityGraph, SharedInfra
from .logging_utils import get_logger


@dataclass
class RunReport:
    """Aggregate output of a reconnaissance run."""

    target: str
    started_at: float
    finished_at: float
    config: Config
    graph: EntityGraph
    results: list[CollectorResult] = field(default_factory=list)
    shared_infra: list[SharedInfra] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return self.finished_at - self.started_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration, 3),
            "stats": self.graph.stats(),
            "collectors": [
                {
                    "name": r.name,
                    "ok": r.ok,
                    "error": r.error,
                    "raw_count": r.raw_count,
                    "subdomains": len(r.subdomains),
                    "resolutions": len(r.resolutions),
                    "urls": len(r.urls),
                }
                for r in self.results
            ],
            "subdomains": self.graph.subdomains(),
            "ips": self.graph.ips(),
            "urls": self.graph.urls(),
            "txt_records": sorted(
                {t for r in self.results for t in r.txt}
            ),
            "shared_infrastructure": [
                {"ip": s.ip, "hosts": s.hosts} for s in self.shared_infra
            ],
            "graph": self.graph.to_dict(),
        }


class Engine:
    """Runs the configured collectors against a target and correlates results."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.log = get_logger("engine")

    def _build_collectors(self) -> list[BaseCollector]:
        collectors: list[BaseCollector] = []
        for name in self.config.enabled_collectors:
            cls = REGISTRY.get(name)
            if cls is None:
                self.log.warning("unknown collector %r, skipping", name)
                continue
            collectors.append(cls(self.config))
        return collectors

    async def run(self, target: str) -> RunReport:
        target = target.lower().strip(".")
        started = time.time()
        graph = EntityGraph(target)
        collectors = self._build_collectors()

        # Split resolve collectors out so they can consume discovery output.
        primary = [c for c in collectors if not isinstance(c, ResolveCollector)]
        resolvers = [c for c in collectors if isinstance(c, ResolveCollector)]

        limits = httpx.Limits(max_connections=self.config.concurrency)
        headers = {"User-Agent": self.config.user_agent}
        results: list[CollectorResult] = []
        async with httpx.AsyncClient(
            timeout=self.config.timeout,
            headers=headers,
            limits=limits,
            follow_redirects=True,
        ) as client:
            primary_results = await asyncio.gather(
                *(c.run(target, client) for c in primary)
            )
            results.extend(primary_results)
            for r in primary_results:
                self._ingest(graph, r)

            # Feed discovered subdomains into resolve collectors.
            discovered = set(graph.subdomains()) | {target}
            for rc in resolvers:
                rc.set_hosts(sorted(discovered))
            if resolvers:
                resolve_results = await asyncio.gather(
                    *(c.run(target, client) for c in resolvers)
                )
                results.extend(resolve_results)
                for r in resolve_results:
                    self._ingest(graph, r)

        shared = graph.correlate_shared_infra()
        finished = time.time()
        return RunReport(
            target=target,
            started_at=started,
            finished_at=finished,
            config=self.config,
            graph=graph,
            results=results,
            shared_infra=shared,
        )

    def _ingest(self, graph: EntityGraph, result: CollectorResult) -> None:
        if not result.ok:
            return
        for sub in result.subdomains:
            graph.add_subdomain(sub)
        for host, ip in result.resolutions:
            graph.add_resolution(host, ip)
        for host, url in result.urls:
            graph.add_url(host, url)
        for host, mx in result.mx:
            graph.add_mx(host, mx)
        for host, ns in result.ns:
            graph.add_ns(host, ns)


def run_sync(config: Config, target: str) -> RunReport:
    """Convenience synchronous wrapper around :meth:`Engine.run`."""
    return asyncio.run(Engine(config).run(target))
