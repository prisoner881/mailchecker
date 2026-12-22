import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import pytest


@pytest.fixture(autouse=True)
def _no_shared_cache_discovery(monkeypatch):
    """Tests never find the sourcecache that may be running on this machine."""
    monkeypatch.setenv("MAILCHECKER_SOURCE_CACHE", "off")
    monkeypatch.delenv("MAILCHECKER_FRESH", raising=False)
