"""Entity graph build and correlation tests."""

from __future__ import annotations

from ghostrecon.graph import EntityGraph


def test_graph_build_basic():
    g = EntityGraph("example.com")
    g.add_subdomain("www.example.com")
    g.add_subdomain("api.example.com")
    g.add_resolution("www.example.com", "1.2.3.4")
    g.add_url("www.example.com", "https://www.example.com/login")
    g.add_mx("example.com", "mail.example.com")
    g.add_ns("example.com", "ns1.example.com")

    assert "www.example.com" in g.subdomains()
    assert "api.example.com" in g.subdomains()
    assert "1.2.3.4" in g.ips()
    assert "https://www.example.com/login" in g.urls()
    stats = g.stats()
    assert stats["subdomain"] >= 2
    assert stats["ip"] == 1
    assert stats["edges"] > 0


def test_graph_dedupes_edges():
    g = EntityGraph("example.com")
    g.add_subdomain("www.example.com")
    g.add_subdomain("www.example.com")
    g.add_resolution("www.example.com", "1.2.3.4")
    g.add_resolution("www.example.com", "1.2.3.4")
    # only one has_subdomain and one resolves_to edge
    relations = [d["relation"] for _, _, d in g.g.edges(data=True)]
    assert relations.count("has_subdomain") == 1
    assert relations.count("resolves_to") == 1


def test_correlate_shared_infra():
    g = EntityGraph("example.com")
    for host in ["a.example.com", "b.example.com", "c.example.com"]:
        g.add_subdomain(host)
    g.add_resolution("a.example.com", "10.0.0.1")
    g.add_resolution("b.example.com", "10.0.0.1")
    g.add_resolution("c.example.com", "10.0.0.2")

    shared = g.correlate_shared_infra()
    assert len(shared) == 1
    entry = shared[0]
    assert entry.ip == "10.0.0.1"
    assert set(entry.hosts) == {"a.example.com", "b.example.com"}


def test_correlate_no_shared():
    g = EntityGraph("example.com")
    g.add_resolution("a.example.com", "10.0.0.1")
    g.add_resolution("b.example.com", "10.0.0.2")
    assert g.correlate_shared_infra() == []


def test_to_dict_serializable():
    g = EntityGraph("example.com")
    g.add_subdomain("www.example.com")
    g.add_resolution("www.example.com", "1.2.3.4")
    data = g.to_dict()
    assert "nodes" in data and "edges" in data
    assert any(n["id"] == "example.com" for n in data["nodes"])
    assert any(e["relation"] == "resolves_to" for e in data["edges"])
