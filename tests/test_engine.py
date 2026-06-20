"""Engine orchestration tests with mocked HTTP and DNS."""

from __future__ import annotations

import pytest

from ghostrecon.config import Config
from ghostrecon.engine import Engine


@pytest.mark.asyncio
async def test_engine_http_only_with_mock(httpx_mock, crtsh_data, wayback_data):
    # Serve crt.sh and wayback responses; match by URL host.
    def handler(request):
        import httpx

        if "crt.sh" in str(request.url):
            return httpx.Response(200, json=crtsh_data)
        return httpx.Response(200, json=wayback_data)

    httpx_mock.add_callback(handler, is_reusable=True)

    cfg = Config(enabled_collectors=["crtsh", "wayback"], retries=1)
    report = await Engine(cfg).run("example.com")

    subs = report.graph.subdomains()
    assert "www.example.com" in subs
    assert any("example.com" in u for u in report.graph.urls())
    # all collectors recorded
    names = {r.name for r in report.results}
    assert names == {"crtsh", "wayback"}


@pytest.mark.asyncio
async def test_engine_unknown_collector_skipped():
    cfg = Config(enabled_collectors=["does-not-exist"], retries=1)
    report = await Engine(cfg).run("example.com")
    assert report.results == []
    # apex domain node always present
    assert "example.com" in list(report.graph.g.nodes)


@pytest.mark.asyncio
async def test_engine_to_dict_shape(httpx_mock, crtsh_data):
    httpx_mock.add_response(json=crtsh_data)
    cfg = Config(enabled_collectors=["crtsh"], retries=1)
    report = await Engine(cfg).run("example.com")
    data = report.to_dict()
    for key in ("target", "stats", "collectors", "subdomains", "graph"):
        assert key in data
