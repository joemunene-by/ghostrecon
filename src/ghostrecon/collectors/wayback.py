"""Wayback Machine CDX collector.

Queries the Internet Archive CDX API for historical URLs captured for a domain
and its subdomains.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import httpx

from .base import BaseCollector, CollectorResult


class WaybackCollector(BaseCollector):
    name = "wayback"

    BASE_URL = "https://web.archive.org/cdx/search/cdx"

    async def collect(self, target: str, client: httpx.AsyncClient) -> CollectorResult:
        resp = await self._get(
            client,
            self.BASE_URL,
            params={
                "url": f"*.{target}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": str(self.config.wayback_limit),
            },
        )
        data = resp.json()
        return self.parse(target, data)

    def parse(self, target: str, data: Any) -> CollectorResult:
        """Extract (host, url) pairs from a CDX JSON response.

        The CDX JSON format is a list of rows where the first row is a header.
        With ``fl=original`` each data row is a single-element list holding the
        captured URL.
        """
        result = CollectorResult(name=self.name)
        target = target.lower().strip(".")
        if not isinstance(data, list) or not data:
            return result
        rows = data[1:] if self._looks_like_header(data[0]) else data
        result.raw_count = len(rows)
        seen: set[tuple[str, str]] = set()
        for row in rows:
            url = self._extract_url(row)
            if not url:
                continue
            host = urlsplit(url).hostname
            if not host:
                continue
            host = host.lower().strip(".")
            if host != target and not host.endswith("." + target):
                continue
            pair = (host, url)
            if pair not in seen:
                seen.add(pair)
                result.urls.append(pair)
        result.urls.sort()
        return result

    @staticmethod
    def _looks_like_header(row: Any) -> bool:
        return isinstance(row, list) and "original" in row

    @staticmethod
    def _extract_url(row: Any) -> str | None:
        if isinstance(row, list) and row:
            return str(row[0])
        if isinstance(row, str):
            return row
        return None
