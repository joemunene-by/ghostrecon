"""Shared pytest fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def crtsh_data():
    return load_fixture("crtsh_sample.json")


@pytest.fixture
def wayback_data():
    return load_fixture("wayback_cdx_sample.json")
