"""Parser unit tests for collectors, driven by canned fixtures."""

from __future__ import annotations

from ghostrecon.collectors.crtsh import CrtShCollector
from ghostrecon.collectors.wayback import WaybackCollector
from ghostrecon.config import Config


def test_crtsh_parse_extracts_subdomains(crtsh_data):
    collector = CrtShCollector(Config())
    result = collector.parse("example.com", crtsh_data)

    assert result.ok
    subs = set(result.subdomains)
    assert "www.example.com" in subs
    assert "api.example.com" in subs
    assert "mail.example.com" in subs
    assert "dev.example.com" in subs
    assert "staging.example.com" in subs
    # apex domain is in-scope
    assert "example.com" in subs
    # wildcard normalized, no leading "*."
    assert not any(s.startswith("*") for s in subs)
    # out-of-scope and email entries excluded
    assert "unrelated.notexample.org" not in subs
    assert not any("@" in s for s in subs)


def test_crtsh_parse_handles_garbage():
    collector = CrtShCollector(Config())
    assert collector.parse("example.com", {}).subdomains == []
    assert collector.parse("example.com", None).subdomains == []
    assert collector.parse("example.com", []).subdomains == []


def test_wayback_parse_extracts_in_scope_urls(wayback_data):
    collector = WaybackCollector(Config())
    result = collector.parse("example.com", wayback_data)

    assert result.ok
    urls = [u for _, u in result.urls]
    assert "http://www.example.com/" in urls
    assert "https://api.example.com/v1/status" in urls
    assert "https://example.com/robots.txt" in urls
    # header row not treated as data
    assert "original" not in urls
    # out-of-scope host excluded
    assert all("notexample.org" not in u for u in urls)
    # host pairing is correct
    hosts = {h for h, _ in result.urls}
    assert "www.example.com" in hosts


def test_wayback_parse_empty():
    collector = WaybackCollector(Config())
    assert collector.parse("example.com", []).urls == []
    assert collector.parse("example.com", [["original"]]).urls == []
