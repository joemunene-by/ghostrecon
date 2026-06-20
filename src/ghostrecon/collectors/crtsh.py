"""crt.sh certificate transparency collector.

Queries the public crt.sh JSON endpoint for certificates issued for a domain
and extracts the subdomains found in the common name and SAN fields.
"""

from __future__ import annotations

from typing import Any

import httpx

from .base import BaseCollector, CollectorResult


class CrtShCollector(BaseCollector):
    name = "crtsh"

    BASE_URL = "https://crt.sh/"

    async def collect(self, target: str, client: httpx.AsyncClient) -> CollectorResult:
        resp = await self._get(
            client,
            self.BASE_URL,
            params={"q": f"%.{target}", "output": "json"},
        )
        data = resp.json()
        return self.parse(target, data)

    def parse(self, target: str, data: Any) -> CollectorResult:
        """Extract subdomains from a crt.sh JSON payload.

        Each entry may contain newline-separated names in ``name_value`` and a
        single ``common_name``. Wildcards are normalized to their base label.
        """
        result = CollectorResult(name=self.name)
        target = target.lower().strip(".")
        found: set[str] = set()
        if not isinstance(data, list):
            return result
        result.raw_count = len(data)
        for entry in data:
            if not isinstance(entry, dict):
                continue
            names: list[str] = []
            if entry.get("common_name"):
                names.append(str(entry["common_name"]))
            if entry.get("name_value"):
                names.extend(str(entry["name_value"]).split("\n"))
            for name in names:
                cleaned = name.strip().lower().lstrip("*.").strip(".")
                if not cleaned or "@" in cleaned:
                    continue
                if cleaned == target or cleaned.endswith("." + target):
                    found.add(cleaned)
        result.subdomains = sorted(found)
        return result
