"""Windows hardware counters through ETW (#19): the parts that need no trace.

The trace itself needs Administrator and was verified by hand on an Intel
i7-12700H with virtualization-based security running (bench/pmu_calibration.md).
These tests cover what turns its events into per-process totals, and how the
engine uses it.
"""

import struct
from types import SimpleNamespace

import pytest

from minersentry import etwpmc
from minersentry.config import Config
from minersentry.engine import Engine


def _source_entry(source: int, name: str, last: bool = False) -> bytes:
    text = name.encode("utf-16-le") + b"\0\0"
    size = 24 + len(text)
    size += (-size) % 8
    head = struct.pack("<IIIIQ", 0 if last else size, source, 4096, 2**31 - 1, 0)
    return (head + text).ljust(size, b"\0")


# == profile sources ========================================================
def test_profile_source_list_is_parsed_by_name():
    buf = (_source_entry(0, "Timer") + _source_entry(33, "InstructionsRetiredFixed")
           + _source_entry(29, "LLCMisses", last=True))
    assert etwpmc.parse_profile_sources(buf) == {
        "Timer": 0, "InstructionsRetiredFixed": 33, "LLCMisses": 29}


def test_a_looping_or_truncated_list_does_not_hang_or_raise():
    assert etwpmc.parse_profile_sources(b"\x01" * 10) == {}     # shorter than a header
    looping = bytearray(_source_entry(1, "A") + _source_entry(2, "B"))
    struct.pack_into("<I", looping, len(_source_entry(1, "A")), 2**32 - 1)  # points far away
    assert etwpmc.parse_profile_sources(bytes(looping)) == {"A": 1, "B": 2}
    pointing_back = bytearray(_source_entry(1, "A"))
    struct.pack_into("<I", pointing_back, 0, 0)
    assert etwpmc.parse_profile_sources(bytes(pointing_back)) == {"A": 1}


def test_sources_are_picked_by_preference_and_all_are_required():
    available = {"InstructionRetired": 26, "InstructionsRetiredFixed": 33,
                 "UnhaltedCoreCyclesFixed": 34, "LLCReference": 28, "LLCMisses": 29,
                 "BranchInstructionRetired": 30}
    keys, ids = etwpmc.pick_sources(available)
    assert dict(zip(keys, ids)) == {"instructions": 33, "cycles": 34, "llc_refs": 28,
                                    "llc_misses": 29, "branches": 30}
    del available["LLCReference"]
    assert etwpmc.pick_sources(available) is None, "a VM offering only some counters"
    assert etwpmc.pick_sources({"Timer": 0}) is None


# == turning context switches into per-thread totals ========================
def test_the_switched_out_thread_gets_the_difference():
    acc = etwpmc.Accumulator()
    acc.feed(0, old_tid=7, counters=(100, 10))      # first switch on CPU 0: baseline
    acc.feed(0, old_tid=9, counters=(160, 14))      # thread 9 ran 60 / 4
    acc.feed(1, old_tid=9, counters=(5, 1))         # CPU 1 baseline
    acc.feed(0, old_tid=9, counters=(200, 20))      # thread 9 ran again: 40 / 6
    acc.feed(1, old_tid=11, counters=(25, 3))       # thread 11 on CPU 1: 20 / 2
    assert acc.totals == {9: [100, 10], 11: [20, 2]}


def test_the_idle_thread_and_wrapped_counters_are_not_counted():
    acc = etwpmc.Accumulator()
    acc.feed(0, 0, (100, 10))
    acc.feed(0, 0, (150, 15))                       # idle thread: not attributed
    acc.feed(0, 5, (10, 1))                         # counter went backwards
    acc.feed(0, 5, (30, 4))
    assert acc.totals == {5: [20, 3]} and acc.skipped == 1


def test_thread_totals_are_summed_per_process():
    totals = {1: [10, 100], 2: [5, 50], 3: [1, 1]}
    assert etwpmc.counts_by_pid(totals, {1: 500, 2: 500}) == {500: (15, 150)}


def test_sample_off_windows_says_so():
    if etwpmc.IS_WINDOWS:
        pytest.skip("Windows")
    s = etwpmc.sample(lambda: {}, 0.1)
    assert s.error and not s.counts
    assert etwpmc.available() is False


# == the engine =============================================================
@pytest.fixture
def engine(monkeypatch):
    cfg = Config(pool_intel_enabled=False, gpu_enabled=False, procevents_enabled=False)
    e = Engine(cfg=cfg)
    monkeypatch.setattr(etwpmc, "IS_WINDOWS", True)
    monkeypatch.setattr(e, "_live_ctime", lambda pid: 1.0)
    monkeypatch.setattr("minersentry.engine.perfcounters.available", lambda: False)
    yield e
    e.close()


def test_one_window_covers_every_target(engine, monkeypatch):
    windows = []
    monkeypatch.setattr(etwpmc, "available", lambda: True)
    monkeypatch.setattr(etwpmc, "thread_map", lambda pids: {})

    def fake_sample(tid_to_pid, interval, wanted=None):
        windows.append(interval)
        return etwpmc.Sample(counts={101: {"instructions": 1}, 102: {"instructions": 2}})
    monkeypatch.setattr(etwpmc, "sample", fake_sample)
    monkeypatch.setattr(engine, "scan_memory", lambda pid: SimpleNamespace(error=""))
    engine.deep_sweep([101, 102, 103])
    assert windows == [engine.cfg.pmu_window], "one trace for the whole sweep"
    assert set(engine._perf_counts) == {101, 102}


def test_unavailable_counters_are_reported_once(engine, monkeypatch):
    events = []
    monkeypatch.setattr(engine.audit, "event", events.append)
    monkeypatch.setattr(etwpmc, "available", lambda: False)
    monkeypatch.setattr(engine, "scan_memory", lambda pid: SimpleNamespace(error=""))
    engine.deep_sweep([101])
    engine.deep_sweep([101])
    assert len([e for e in events if "hardware counters" in e]) == 1


def test_a_failing_trace_never_costs_the_memory_scan(engine, monkeypatch):
    monkeypatch.setattr(etwpmc, "available", lambda: True)
    monkeypatch.setattr(etwpmc, "sample", lambda *a, **k: (_ for _ in ()).throw(OSError("x")))
    scanned = []
    monkeypatch.setattr(engine, "scan_memory", lambda pid: scanned.append(pid))
    engine.deep_sweep([101, 102])
    assert scanned == [101, 102]


def test_a_reused_pid_does_not_inherit_the_counts(engine, monkeypatch):
    monkeypatch.setattr(etwpmc, "available", lambda: True)
    monkeypatch.setattr(etwpmc, "thread_map", lambda pids: {})
    monkeypatch.setattr(etwpmc, "sample", lambda *a, **k: etwpmc.Sample(
        counts={101: {"instructions": 1}}))
    monkeypatch.setattr(engine, "_same_process", lambda pid, ctime: False)
    engine.sample_counters([101])
    assert 101 not in engine._perf_counts


@pytest.mark.skipif(not etwpmc.IS_WINDOWS, reason="the structures exist on Windows")
def test_the_fast_path_offsets_match_the_structures():
    """The callback reads raw offsets for speed; they must stay what the
    ctypes declarations of EVENT_RECORD say they are."""
    rec, hdr, desc = etwpmc._EVENT_RECORD, etwpmc._EVENT_HEADER, etwpmc._EVENT_DESCRIPTOR
    assert hdr.ProviderId.offset == etwpmc._OFF_PROVIDER
    assert hdr.EventDescriptor.offset + desc.Opcode.offset == etwpmc._OFF_OPCODE
    assert rec.BufferContext.offset == etwpmc._OFF_TAIL
    assert rec.ExtendedDataCount.offset == etwpmc._OFF_TAIL + 4
    assert rec.UserDataLength.offset == etwpmc._OFF_TAIL + 6
    assert rec.ExtendedData.offset == etwpmc._OFF_TAIL + 8
    assert rec.UserData.offset == etwpmc._OFF_TAIL + 16
    assert etwpmc._OFF_TAIL + etwpmc._REC_TAIL.size == etwpmc._REC_HEAD
    item = etwpmc._EXT_ITEM
    assert (item.ExtType.offset, item.DataSize.offset, item.DataPtr.offset) == (2, 6, 8)
    assert etwpmc._EXT_LAYOUT.size == etwpmc._EXT_SIZE == 16


@pytest.mark.skipif(not etwpmc.IS_WINDOWS, reason="Toolhelp is Windows")
def test_the_thread_snapshot_matches_psutil_for_our_own_process():
    import os
    import threading
    import psutil
    stop = threading.Event()
    extra = threading.Thread(target=stop.wait, daemon=True)
    extra.start()
    try:
        mine = etwpmc.thread_map([os.getpid()])
        assert set(mine) == {t.id for t in psutil.Process().threads()}
        assert set(mine.values()) == {os.getpid()}
    finally:
        stop.set()


def test_no_pids_means_no_snapshot():
    assert etwpmc.thread_map([]) == {}
