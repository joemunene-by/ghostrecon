"""Mocked-network tests for HTTP collectors (no live calls)."""

from __future__ import annotations

import httpx
import pytest

from ghostrecon.collectors.base import BaseCollector, CollectorResult
from ghostrecon.collectors.crtsh import CrtShCollector
from ghostrecon.collectors.wayback import WaybackCollector
from ghostrecon.config import Config


@pytest.mark.asyncio
async def test_crtsh_collect_mocked(httpx_mock, crtsh_data):
    httpx_mock.add_response(json=crtsh_data)
    collector = CrtShCollector(Config(retries=1))
    async with httpx.AsyncClient() as client:
        result = await collector.collect("example.com", client)
    assert result.ok
    assert "www.example.com" in result.subdomains


@pytest.mark.asyncio
async def test_wayback_collect_mocked(httpx_mock, wayback_data):
    httpx_mock.add_response(json=wayback_data)
    collector = WaybackCollector(Config(retries=1))
    async with httpx.AsyncClient() as client:
        result = await collector.collect("example.com", client)
    assert result.ok
    assert any(h == "www.example.com" for h, _ in result.urls)


@pytest.mark.asyncio
async def test_collector_retries_then_succeeds(httpx_mock, crtsh_data):
    httpx_mock.add_exception(httpx.ConnectError("boom"))
    httpx_mock.add_response(json=crtsh_data)
    collector = CrtShCollector(Config(retries=3, backoff=0.0))
    async with httpx.AsyncClient() as client:
        result = await collector.collect("example.com", client)
    assert result.ok
    assert result.subdomains


@pytest.mark.asyncio
async def test_failing_collector_isolated_by_run(httpx_mock):
    httpx_mock.add_exception(httpx.ConnectError("down"))
    httpx_mock.add_exception(httpx.ConnectError("down"))
    httpx_mock.add_exception(httpx.ConnectError("down"))
    collector = CrtShCollector(Config(retries=3, backoff=0.0))
    async with httpx.AsyncClient() as client:
        # run() must not raise even though all attempts fail
        result = await collector.run("example.com", client)
    assert isinstance(result, CollectorResult)
    assert result.ok is False
    assert result.error


class _BoomCollector(BaseCollector):
    name = "boom"

    async def collect(self, target, client):  # noqa: D401
        raise RuntimeError("intentional failure")


@pytest.mark.asyncio
async def test_base_run_swallows_exceptions():
    collector = _BoomCollector(Config())
    async with httpx.AsyncClient() as client:
        result = await collector.run("example.com", client)
    assert result.ok is False
    assert "intentional failure" in (result.error or "")
