"""Base collector abstraction.

Each collector is an async, pluggable unit that queries one passive data
source and returns a structured :class:`CollectorResult`. Parsing is split
into a pure ``parse`` method so it can be unit-tested against canned fixtures
without any network access.
"""

from __future__ import annotations

import abc
import asyncio
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..config import Config
from ..logging_utils import get_logger


@dataclass
class CollectorResult:
    """Normalized output of a single collector run."""

    name: str
    ok: bool = True
    error: str | None = None
    subdomains: list[str] = field(default_factory=list)
    resolutions: list[tuple[str, str]] = field(default_factory=list)  # (host, ip)
    urls: list[tuple[str, str]] = field(default_factory=list)  # (host, url)
    mx: list[tuple[str, str]] = field(default_factory=list)  # (host, mx)
    ns: list[tuple[str, str]] = field(default_factory=list)  # (host, ns)
    txt: list[str] = field(default_factory=list)
    raw_count: int = 0


class BaseCollector(abc.ABC):
    """Abstract base class for all collectors."""

    #: short, stable identifier used in config and CLI
    name: str = "base"

    def __init__(self, config: Config) -> None:
        self.config = config
        self.log = get_logger(self.name)
        self._rate_lock = asyncio.Lock()
        self._last_request = 0.0

    async def run(self, target: str, client: httpx.AsyncClient) -> CollectorResult:
        """Execute the collector, never raising: failures are captured.

        A failing collector returns a result with ``ok=False`` so that one
        broken source cannot crash the overall run.
        """
        try:
            return await self.collect(target, client)
        except Exception as exc:  # noqa: BLE001 - intentional isolation boundary
            self.log.warning("collector %s failed: %s", self.name, exc)
            return CollectorResult(name=self.name, ok=False, error=str(exc))

    @abc.abstractmethod
    async def collect(self, target: str, client: httpx.AsyncClient) -> CollectorResult:
        """Perform the collection. Implementations may raise; ``run`` isolates."""
        raise NotImplementedError

    # shared helpers --------------------------------------------------------
    async def _rate_limit(self) -> None:
        """Enforce a minimum interval between requests if configured."""
        if self.config.rate_limit <= 0:
            return
        async with self._rate_lock:
            loop = asyncio.get_event_loop()
            now = loop.time()
            wait = self._last_request + self.config.rate_limit - now
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request = asyncio.get_event_loop().time()

    async def _get(
        self, client: httpx.AsyncClient, url: str, **kwargs: Any
    ) -> httpx.Response:
        """GET with retries and exponential backoff, honoring rate limits."""
        last_exc: Exception | None = None
        for attempt in range(self.config.retries):
            await self._rate_limit()
            try:
                resp = await client.get(url, **kwargs)
                resp.raise_for_status()
                return resp
            except httpx.HTTPError as exc:
                last_exc = exc
                delay = self.config.backoff * (2**attempt)
                self.log.debug(
                    "request to %s failed (attempt %d/%d): %s",
                    url,
                    attempt + 1,
                    self.config.retries,
                    exc,
                )
                if attempt + 1 < self.config.retries:
                    await asyncio.sleep(delay)
        assert last_exc is not None
        raise last_exc
