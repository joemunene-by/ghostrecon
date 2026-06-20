"""Resolve collector tests with dnspython mocked."""

from __future__ import annotations

import pytest

from ghostrecon.collectors import resolve as resolve_mod
from ghostrecon.collectors.resolve import ResolveCollector
from ghostrecon.config import Config


class _FakeRdata:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


class _FakeResolver:
    lifetime = 0
    timeout = 0

    def resolve(self, host, rtype):
        if rtype == "A" and host == "www.example.com":
            return [_FakeRdata("1.2.3.4")]
        if rtype == "A" and host == "api.example.com":
            return [_FakeRdata("1.2.3.4")]
        raise RuntimeError("no record")


@pytest.mark.asyncio
async def test_resolve_collector(monkeypatch):
    monkeypatch.setattr(resolve_mod.dns.resolver, "Resolver", _FakeResolver)
    collector = ResolveCollector(Config(concurrency=4))
    collector.set_hosts(["www.example.com", "api.example.com", "missing.example.com"])

    result = await collector.collect("example.com", client=None)
    assert result.ok
    pairs = set(result.resolutions)
    assert ("www.example.com", "1.2.3.4") in pairs
    assert ("api.example.com", "1.2.3.4") in pairs
    assert not any(h == "missing.example.com" for h, _ in result.resolutions)
