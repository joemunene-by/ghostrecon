"""Configuration model for ghostrecon runs."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_COLLECTORS = ["crtsh", "dns", "wayback", "resolve"]


@dataclass
class Config:
    """Runtime configuration for a reconnaissance run.

    Values can be supplied via CLI flags or a YAML file. CLI flags take
    precedence over YAML values, which take precedence over these defaults.
    """

    target: str = ""
    timeout: float = 20.0
    concurrency: int = 10
    retries: int = 3
    backoff: float = 0.5
    rate_limit: float = 0.0  # minimum seconds between requests per collector; 0 disables
    user_agent: str = "ghostrecon/0.1.0 (+https://github.com/joemunene-by/ghostrecon)"
    enabled_collectors: list[str] = field(default_factory=lambda: list(DEFAULT_COLLECTORS))
    wayback_limit: int = 200
    verbose: bool = False

    @classmethod
    def from_yaml(cls, path: str | Path) -> Config:
        """Build a config from a YAML file, ignoring unknown keys."""
        data: dict[str, Any] = yaml.safe_load(Path(path).read_text()) or {}
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Config:
        """Build a config from a mapping, ignoring unknown keys."""
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)

    def merge_cli(self, **overrides: Any) -> Config:
        """Return a copy with non-None CLI overrides applied."""
        current = {f.name: getattr(self, f.name) for f in self.__dataclass_fields__.values()}
        for key, value in overrides.items():
            if value is not None and key in current:
                current[key] = value
        return Config(**current)
