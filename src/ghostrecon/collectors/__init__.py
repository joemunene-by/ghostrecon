"""Collector registry."""

from __future__ import annotations

from .base import BaseCollector, CollectorResult
from .crtsh import CrtShCollector
from .dns import DnsCollector
from .resolve import ResolveCollector
from .wayback import WaybackCollector

#: maps collector name -> class
REGISTRY: dict[str, type[BaseCollector]] = {
    CrtShCollector.name: CrtShCollector,
    DnsCollector.name: DnsCollector,
    WaybackCollector.name: WaybackCollector,
    ResolveCollector.name: ResolveCollector,
}

__all__ = [
    "BaseCollector",
    "CollectorResult",
    "CrtShCollector",
    "DnsCollector",
    "ResolveCollector",
    "WaybackCollector",
    "REGISTRY",
]
