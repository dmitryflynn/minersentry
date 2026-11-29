"""The hardware-counter (`perf`) signal: RandomX's shape, not its miss rate.

The fixtures are real counter totals: two-second windows measured with
etwpmc on an Intel i7-12700H (virtualization-based security on), against the
RandomX reference implementation (tevador/RandomX v1.2.3, benchmark mode, no
pool) and the benign programs that were running or deliberately started.
Order: (instructions, cycles, LLC references, LLC misses, branches).
See bench/pmu_calibration.md.
"""

import os
import struct
import sys

import pytest

from minersentry import perfcounters, pmu
from minersentry.config import Config
from minersentry.scoring import Signal, combine, score_perf

CFG = Config()
KEYS = ("instructions", "cycles", "llc_refs", "llc_misses", "branches")

RANDOMX_FAST = {
    "fast mode, 1 thread": (3099408868, 4086251914, 85650716, 8311118, 153007109),
    "fast mode, 4 threads": (11402049022, 16168780060, 380177992, 37349495, 563653257),
    "fast mode, throttled to 25%": (661268114, 942664151, 20151287, 4919185, 33072120),
}
RANDOMX_LIGHT = (4949935071, 3493425330, 39072010, 10172302, 35571887)

BENIGN = {
    "random gather over 256 MiB": (1460265431, 2656584333, 180565179, 130770941, 253384270),
    "streaming sum over 256 MiB": (3493400799, 2686690056, 291073088, 248460360, 698740375),
    "matrix multiply": (62023722808, 17284409562, 82827446, 28349592, 5472251691),
    "SHA-256": (4537804870, 2670627899, 44861948, 27782250, 29248000),
    "lzma compress": (3578531952, 2672686502, 125411917, 25923807, 431803060),
    "zlib compress": (4018143690, 2730592252, 14044523, 4931572, 619561900),
    "numpy sort": (5496547973, 2688476568, 50033985, 29161576, 439160392),
    "JSON parsing in Python": (6077548317, 2671509912, 82219455, 45127983, 1355707849),
    "brave.exe (busy tab)": (10242123619, 5684101878, 119585754, 54445531, 1844058161),
    "brave.exe": (1328714768, 1598940296, 68505393, 29394772, 253487326),
    "brave.exe (2)": (641030047, 744024027, 31705966, 12431935, 105091934),
    "brave.exe (3)": (593004451, 1220785061, 52521434, 25785679, 110627563),
    "KillerNetworkService.exe": (308537242, 304883375, 3883908, 1802390, 66126345),
    "svchost.exe": (71765885, 198901473, 6958133, 3256638, 13894455),
    "svchost.exe (2)": (99455353, 177538829, 4991862, 1621980, 20181673),
    "PhoneExperienceHost.exe": (77843339, 207681726, 6919441, 2779841, 16032584),
    "python.exe": (390821972, 714792823, 23954126, 9771798, 81070377),
    "Spotify.exe": (73609646, 82189230, 2702345, 1522448, 9151230),
    "WUDFHost.exe": (86220755, 178192076, 4218344, 1937285, 18558706),
    "dwm.exe": (182219733, 387387224, 19897443, 11585753, 40111413),
    "audiodg.exe": (125018611, 159125043, 8133426, 5753144, 20201476),
    # From the final end-to-end run, rebuilt from the ratios it printed: L3
    # hit rates as high as RandomX's, kept out by their branch density alone.
    "WUDFHost.exe (88% L3 hits)": (10**9, 10**9, 48 * 10**6, 5_760_000, 211 * 10**6),
    "RobloxCrashHandler.exe (90% L3 hits)": (10**9, 10**9, 232 * 10**6, 23_200_000,
                                             193 * 10**6),
}


def counts(values):
    return dict(zip(KEYS, values))


# == the fingerprint ========================================================
@pytest.mark.parametrize("label", RANDOMX_FAST)
def test_randomx_fast_mode_is_recognised(label):
    s = score_perf(counts(RANDOMX_FAST[label]), CFG)
    assert s.score == CFG.perf_score_strong, s.detail
    assert "fast mode" in s.detail


def test_throttling_does_not_hide_it():
    """The point of the signal: a miner capped to a quarter of a core still
    has the same shape, because every figure is per instruction it ran."""
    full = pmu.classify(counts(RANDOMX_FAST["fast mode, 1 thread"]), CFG)
    capped = pmu.classify(counts(RANDOMX_FAST["fast mode, throttled to 25%"]), CFG)
    assert full.kind == capped.kind == "fast"
    assert abs(full.branches_per_ki - capped.branches_per_ki) < 5


def test_randomx_light_mode_is_recognised_at_the_lower_score():
    s = score_perf(counts(RANDOMX_LIGHT), CFG)
    assert s.score == CFG.perf_score_moderate and "light mode" in s.detail


@pytest.mark.parametrize("label", BENIGN)
def test_benign_programs_do_not_match(label):
    s = score_perf(counts(BENIGN[label]), CFG)
    assert s.score == 0, f"{label}: {s.detail}"


def test_the_old_miss_rate_idea_was_backwards():
    """Why the signal changed. Misses per 1,000 instructions put the Windows
    compositor far above real RandomX; the old thresholds (60 / 150) could
    never fire on a miner and marked dwm.exe."""
    def mpki(values):
        c = counts(values)
        return c["llc_misses"] * 1000 / c["instructions"]
    assert mpki(BENIGN["dwm.exe"]) > 60
    assert all(mpki(v) < 10 for v in RANDOMX_FAST.values())


def test_too_few_instructions_is_no_data_not_clean():
    tiny = counts((1000, 2000, 30, 3, 50))
    assert pmu.classify(tiny, CFG) is None
    assert score_perf(tiny, CFG).detail == "no perf-counter data"


@pytest.mark.parametrize("bad", [None, {}, {"instructions": 10**9},
                                 {k: "x" for k in KEYS}])
def test_missing_or_malformed_counts_are_no_data(bad):
    assert score_perf(bad, CFG).score == 0


def test_no_llc_references_is_not_a_division_by_zero():
    c = counts((10**9, 10**9, 0, 0, 50 * 10**6))
    assert pmu.classify(c, CFG).kind == ""


# == how it combines ========================================================
def test_perf_plus_dataset_convicts():
    _score, verdict = combine([Signal("perf", 75, ""), Signal("dataset", 70, "")], CFG)
    assert verdict == "Likely Miner"


def test_lone_perf_does_not_convict():
    """One machine's calibration: the shape alone stays out of the blend."""
    _score, verdict = combine([Signal("perf", 75, "")], CFG)
    assert verdict != "Likely Miner"


def test_light_shape_plus_memory_strings_convicts():
    _s, verdict = combine([Signal("perf", CFG.perf_score_moderate, ""),
                           Signal("memory", 100, "")], CFG)
    assert verdict == "Likely Miner"


def test_light_shape_plus_dataset_alone_does_not_convict():
    """Light mode does not hold the 2 GiB dataset; the two together are not
    the coherent picture the fast-mode pair is."""
    _s, verdict = combine([Signal("perf", CFG.perf_score_moderate, ""),
                           Signal("dataset", 70, "")], CFG)
    assert verdict != "Likely Miner"


# == the Linux backend ======================================================
def test_perf_is_safe_when_unavailable():
    if not sys.platform.startswith("linux"):
        assert perfcounters.available() is False
        assert perfcounters.paranoid_level() is None
        assert perfcounters.sample_counts(os.getpid()) is None


def test_group_reads_are_summed_across_threads():
    """Layout: nr, then instructions, cycles, LLC refs, LLC misses, branches."""
    idle_main = struct.pack("<6Q", 5, 1_000, 2_000, 10, 1, 200)
    worker = struct.pack("<6Q", 5, 9_000_000, 12_000_000, 280_000, 27_000, 450_000)
    c = perfcounters.counts_from_group_reads([idle_main, worker])
    assert c == {"instructions": 9_001_000, "cycles": 12_002_000,
                 "llc_refs": 280_010, "llc_misses": 27_001, "branches": 450_200}


def test_short_or_partial_group_reads_are_ignored():
    assert perfcounters.counts_from_group_reads([]) is None
    assert perfcounters.counts_from_group_reads([b"short"]) is None
    assert perfcounters.counts_from_group_reads(
        [struct.pack("<6Q", 2, 5, 5, 5, 5, 5)]) is None


def test_thread_ids_main_first(monkeypatch):
    monkeypatch.setattr(perfcounters.os, "listdir", lambda p: ["12", "10", "11", "x"])
    assert perfcounters.thread_ids(11) == [11, 10, 12]
    monkeypatch.setattr(perfcounters.os, "listdir",
                        lambda p: (_ for _ in ()).throw(OSError()))
    assert perfcounters.thread_ids(11) == []
