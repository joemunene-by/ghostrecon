"""DNS records collector.

Resolves A, AAAA, MX, NS, and TXT records for the target domain using
dnspython. Resolution is synchronous, so it is offloaded to a thread to keep
the collector pipeline async-friendly.
"""

from __future__ import annotations

import asyncio

import dns.resolver
import httpx

from .base import BaseCollector, CollectorResult

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]


class DnsCollector(BaseCollector):
    name = "dns"

    async def collect(self, target: str, client: httpx.AsyncClient) -> CollectorResult:
        # client is unused; DNS goes through the system resolver.
        return await asyncio.to_thread(self._resolve_all, target)

    def _resolve_all(self, target: str) -> CollectorResult:
        result = CollectorResult(name=self.name)
        resolver = dns.resolver.Resolver()
        resolver.lifetime = self.config.timeout
        resolver.timeout = self.config.timeout
        target = target.lower().strip(".")
        for rtype in RECORD_TYPES:
            try:
                answers = resolver.resolve(target, rtype)
            except Exception as exc:  # noqa: BLE001 - some record types simply absent
                self.log.debug("no %s record for %s: %s", rtype, target, exc)
                continue
            self._ingest(result, target, rtype, answers)
        return result

    def _ingest(self, result: CollectorResult, target: str, rtype: str, answers) -> None:
        for rdata in answers:
            text = rdata.to_text()
            if rtype in ("A", "AAAA"):
                result.resolutions.append((target, text))
                result.raw_count += 1
            elif rtype == "MX":
                # format: "<pref> <exchange>"
                parts = text.split()
                exchange = parts[-1].strip(".") if parts else text.strip(".")
                result.mx.append((target, exchange))
                result.raw_count += 1
            elif rtype == "NS":
                result.ns.append((target, text.strip(".")))
                result.raw_count += 1
            elif rtype == "TXT":
                result.txt.append(text.strip('"'))
                result.raw_count += 1
