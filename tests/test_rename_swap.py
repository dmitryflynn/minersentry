"""A running image renamed away, with something else put at its old path.

psutil's exe() is the path a process STARTED from; Windows lets a running
image be renamed and leaves that path free. Measured: after renaming a
running a.exe to b.exe, psutil, GetProcessImageFileName and
GetModuleFileNameEx all still said a.exe; QueryFullProcessImageName and
GetMappedFileName said b.exe. Every check of "the process's file" (its
signature, its folder, quarantine's search for it) looked at whatever had
been put at a.exe: a signed decoy made a miner trusted, and quarantine
could not find the miner to stop it.
"""
import os
import shutil
import subprocess
import sys
import time

import psutil
import pytest

from minersentry import quarantine, trust, winpaths
from minersentry.config import Config
from minersentry.engine import Engine, ProcInfo

windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows image paths")


@pytest.fixture
def renamed(tmp_path):
    """A running copy of the interpreter, renamed a.exe -> b.exe; a decoy
    (another copy) then put at a.exe."""
    a, b = str(tmp_path / "a.exe"), str(tmp_path / "b.exe")
    shutil.copy2(sys.executable, a)
    p = subprocess.Popen([a, "-c", "import time; time.sleep(60)"],
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        time.sleep(1.0)
        os.rename(a, b)
        shutil.copy2(sys.executable, a)               # the decoy
        yield p, a, b
    finally:
        p.kill()
        p.wait()


@windows
def test_the_running_file_is_found_after_a_rename(renamed):
    p, a, b = renamed
    assert os.path.normcase(psutil.Process(p.pid).exe()) == os.path.normcase(a)
    assert os.path.normcase(winpaths.image_path(p.pid)) == os.path.normcase(b)


@windows
def test_the_engine_judges_the_running_file_and_still_sees_the_rename(renamed):
    p, a, b = renamed
    eng = Engine(cfg=Config(pool_intel_enabled=False, gpu_enabled=False))
    try:
        eng.scan_once()
        meta = eng._meta[p.pid]
        assert os.path.normcase(meta[1]) == os.path.normcase(b)
        assert os.path.normcase(eng._launch_exe[p.pid]) == os.path.normcase(a)
        # The decoy fills a.exe, so "the image it started from is gone" can't
        # fire here; with nothing put back it does (next test).
    finally:
        eng.close()


@windows
def test_a_rename_with_nothing_put_back_is_still_concealment(tmp_path):
    a, b = str(tmp_path / "a.exe"), str(tmp_path / "b.exe")
    shutil.copy2(sys.executable, a)
    p = subprocess.Popen([a, "-c", "import time; time.sleep(60)"],
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    eng = Engine(cfg=Config(pool_intel_enabled=False, gpu_enabled=False))
    try:
        time.sleep(1.0)
        eng.scan_once()                       # first seen under a.exe
        os.rename(a, b)
        info = ProcInfo(p.pid)
        info.exe = eng._meta[p.pid][1]
        info.name = "a.exe"
        reasons = [r for r, _ in eng._stealth_reasons(info)]
        assert "the image it started from is gone from that path" in reasons
    finally:
        p.kill()
        p.wait()
        eng.close()


@windows
def test_a_signed_decoy_at_the_old_path_earns_no_trust(renamed, monkeypatch):
    """The engine asks about the running file, never the decoy, and asks
    while holding it, so it can't be swapped mid-check."""
    p, a, b = renamed
    asked = []
    monkeypatch.setattr(trust, "_winverifytrust", lambda path: asked.append(path) or True)
    trust._cache.clear()
    eng = Engine(cfg=Config(pool_intel_enabled=False, gpu_enabled=False,
                            signature_untrusted_dirs=()))
    try:
        eng.scan_once()
        asked.clear()                     # other processes were checked too
        trust._cache.clear()
        assert eng._resolve_trust(p.pid, eng._meta[p.pid][1]) is True
        assert asked and all(os.path.normcase(x) == os.path.normcase(b) for x in asked)
        # Asked about the old path (what psutil reports), it refuses outright.
        asked.clear()
        assert eng._resolve_trust(p.pid, a) is False and not asked
    finally:
        eng.close()


def test_a_file_that_cannot_be_held_earns_no_signature_trust(monkeypatch):
    eng = Engine(cfg=Config(pool_intel_enabled=False, gpu_enabled=False))
    try:
        monkeypatch.setattr(trust, "IS_WINDOWS", True)
        monkeypatch.setattr(trust, "is_trusted", lambda *a, **k: True)

        class Never:
            def __init__(self, path):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def __bool__(self):
                return False
        monkeypatch.setattr(winpaths, "held_file", Never)
        monkeypatch.setattr(winpaths, "image_path", lambda pid: r"D:\tools\x.exe")
        assert eng._resolve_trust(1234, r"D:\tools\x.exe") is False
    finally:
        eng.close()


def test_the_trust_cache_does_not_outlive_the_file(tmp_path, monkeypatch):
    """Keyed by path alone, a signed file's answer was kept for whatever was
    written to that path later."""
    f = tmp_path / "tool.exe"
    f.write_bytes(b"MZ signed")
    calls = []
    monkeypatch.setattr(trust, "IS_WINDOWS", True)
    monkeypatch.setattr(trust, "_winverifytrust", lambda path: calls.append(path) or len(calls) == 1,
                        raising=False)          # defined on Windows only
    trust._cache.clear()
    assert trust.is_trusted(str(f), (), ()) is True
    assert trust.is_trusted(str(f), (), ()) is True and len(calls) == 1   # cached
    f.write_bytes(b"MZ a different program")                             # replaced
    assert trust.is_trusted(str(f), (), ()) is False and len(calls) == 2


@windows
def test_quarantine_finds_a_renamed_miner_under_its_real_file(renamed):
    p, a, b = renamed
    assert p.pid in {q.pid for q in quarantine.processes_using(b)}
    assert p.pid not in {q.pid for q in quarantine.processes_using(a)}


@windows
def test_a_held_file_cannot_be_renamed(tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"MZ")
    with winpaths.held_file(str(f)) as held:
        assert held
        with pytest.raises(OSError):
            os.rename(str(f), str(tmp_path / "y.exe"))
    os.rename(str(f), str(tmp_path / "y.exe"))          # released
