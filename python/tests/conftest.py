import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import dzdbgport


@pytest.fixture(autouse=True)
def short_recompile_waits(monkeypatch):
    monkeypatch.setattr(dzdbgport, "RECOMPILE_ERROR_WAIT", 0.2)
    monkeypatch.setattr(dzdbgport, "RECOMPILE_TIMEOUT", 1)
