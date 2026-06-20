"""Entity graph construction and correlation.

The graph models reconnaissance findings as typed nodes (domain, subdomain,
ip, url, mx, ns) connected by typed edges. Correlation groups subdomains that
resolve to a shared IP so shared infrastructure can be flagged.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

# Node types
NODE_DOMAIN = "domain"
NODE_SUBDOMAIN = "subdomain"
NODE_IP = "ip"
NODE_URL = "url"
NODE_MX = "mx"
NODE_NS = "ns"

# Edge relations
EDGE_HAS_SUBDOMAIN = "has_subdomain"
EDGE_RESOLVES_TO = "resolves_to"
EDGE_HAS_URL = "has_url"
EDGE_HAS_MX = "has_mx"
EDGE_HAS_NS = "has_ns"


@dataclass
class SharedInfra:
    """A single IP shared by two or more subdomains/hosts."""

    ip: str
    hosts: list[str] = field(default_factory=list)


class EntityGraph:
    """A typed graph of reconnaissance entities backed by networkx."""

    def __init__(self, target: str) -> None:
        self.target = target
        self.g = nx.MultiDiGraph()
        self.add_node(target, NODE_DOMAIN)

    # node and edge helpers -------------------------------------------------
    def add_node(self, name: str, node_type: str, **attrs: Any) -> str:
        """Add or update a node, keyed by its name."""
        if self.g.has_node(name):
            self.g.nodes[name].update(attrs)
        else:
            self.g.add_node(name, type=node_type, **attrs)
        return name

    def add_edge(self, src: str, dst: str, relation: str, **attrs: Any) -> None:
        """Add a typed edge if an identical relation does not already exist."""
        for _, _, data in self.g.out_edges(src, data=True):
            if data.get("relation") == relation and data.get("_dst") == dst:
                return
        self.g.add_edge(src, dst, relation=relation, _dst=dst, **attrs)

    # ingest helpers --------------------------------------------------------
    def add_subdomain(self, subdomain: str) -> str:
        sub = subdomain.lower().strip(".")
        self.add_node(sub, NODE_SUBDOMAIN)
        self.add_edge(self.target, sub, EDGE_HAS_SUBDOMAIN)
        return sub

    def add_resolution(self, host: str, ip: str) -> None:
        host = host.lower().strip(".")
        self.add_node(host, NODE_SUBDOMAIN if host != self.target else NODE_DOMAIN)
        self.add_node(ip, NODE_IP)
        self.add_edge(host, ip, EDGE_RESOLVES_TO)

    def add_url(self, host: str, url: str) -> None:
        host = host.lower().strip(".")
        self.add_node(host, NODE_SUBDOMAIN if host != self.target else NODE_DOMAIN)
        self.add_node(url, NODE_URL)
        self.add_edge(host, url, EDGE_HAS_URL)

    def add_mx(self, host: str, mx: str) -> None:
        mx = mx.lower().strip(".")
        self.add_node(mx, NODE_MX)
        self.add_edge(host, mx, EDGE_HAS_MX)

    def add_ns(self, host: str, ns: str) -> None:
        ns = ns.lower().strip(".")
        self.add_node(ns, NODE_NS)
        self.add_edge(host, ns, EDGE_HAS_NS)

    # queries ---------------------------------------------------------------
    def nodes_of_type(self, node_type: str) -> list[str]:
        return sorted(n for n, d in self.g.nodes(data=True) if d.get("type") == node_type)

    def subdomains(self) -> list[str]:
        return self.nodes_of_type(NODE_SUBDOMAIN)

    def ips(self) -> list[str]:
        return self.nodes_of_type(NODE_IP)

    def urls(self) -> list[str]:
        return self.nodes_of_type(NODE_URL)

    def correlate_shared_infra(self) -> list[SharedInfra]:
        """Group resolvable hosts by shared IP and return shared infrastructure.

        An IP is considered shared infrastructure when two or more distinct
        hosts resolve to it.
        """
        ip_to_hosts: dict[str, set[str]] = defaultdict(set)
        for src, dst, data in self.g.edges(data=True):
            if data.get("relation") == EDGE_RESOLVES_TO:
                ip_to_hosts[dst].add(src)
        shared: list[SharedInfra] = []
        for ip, hosts in ip_to_hosts.items():
            if len(hosts) >= 2:
                shared.append(SharedInfra(ip=ip, hosts=sorted(hosts)))
        shared.sort(key=lambda s: (-len(s.hosts), s.ip))
        return shared

    def stats(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for _, data in self.g.nodes(data=True):
            counts[data.get("type", "unknown")] += 1
        counts["edges"] = self.g.number_of_edges()
        return dict(counts)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the graph to a JSON-friendly structure."""
        nodes = [
            {"id": n, **dict(d)}
            for n, d in sorted(self.g.nodes(data=True))
        ]
        edges = [
            {
                "source": src,
                "target": dst,
                "relation": data.get("relation"),
            }
            for src, dst, data in self.g.edges(data=True)
        ]
        return {"nodes": nodes, "edges": edges}
