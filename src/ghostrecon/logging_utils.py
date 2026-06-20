"""Logging setup for ghostrecon."""

from __future__ import annotations

import logging

from rich.logging import RichHandler

_CONFIGURED = False


def setup_logging(verbose: bool = False) -> logging.Logger:
    """Configure the root ghostrecon logger and return it."""
    global _CONFIGURED
    level = logging.DEBUG if verbose else logging.INFO
    logger = logging.getLogger("ghostrecon")
    if not _CONFIGURED:
        handler = RichHandler(rich_tracebacks=True, show_path=False, markup=False)
        handler.setFormatter(logging.Formatter("%(message)s", datefmt="[%X]"))
        logger.addHandler(handler)
        logger.propagate = False
        _CONFIGURED = True
    logger.setLevel(level)
    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a child logger under the ghostrecon namespace."""
    base = "ghostrecon"
    return logging.getLogger(f"{base}.{name}" if name else base)
