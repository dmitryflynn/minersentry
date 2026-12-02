"""Shared test fixtures."""

import pytest

from minersentry import quarantine


@pytest.fixture(autouse=True)
def _protected_dir_in_tmp(monkeypatch, tmp_path_factory):
    """An elevated session keeps its journal and quarantine under Program
    Files, and Windows CI runners are elevated: without this, any test that
    journals something would write there. Every test gets its own temporary
    "protected" folder instead, and the lock-down is a no-op (it would lock
    the test process itself out of a folder it does not own as admin)."""
    path = tmp_path_factory.mktemp("protected")
    monkeypatch.setattr(quarantine, "protected_dir", lambda: str(path))
    monkeypatch.setattr(quarantine, "_protected_ready", None)
    monkeypatch.setattr(quarantine, "_lock_down", lambda p, folder=False: True)
    monkeypatch.setattr(quarantine, "_posix_root_only", lambda p: True)
    return path
