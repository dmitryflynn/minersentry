"""RandomX light mode: its counter shape beside a 256 MiB cache-sized region.

Light mode has no ~2 GiB dataset, and its counter shape (few branches, light
L3 traffic that mostly hits) is shared by SHA-256 over a buffer that fits in
L3, so on its own it scored nothing and a light-mode miner with no strings,
arguments or known pool read Clean. What plain hashing does not have is the
cache: RandomX v1.2.3 in light mode held one private region of 268,439,552
bytes (256 MiB plus a 4 KiB heap header) with and without the JIT, at 1 and 4
threads. The size alone is weak (a 256 MiB numpy array matches it; both such
jobs in the false-positive corpus did and stayed Clean), so the region never
decides a verdict without the light-mode shape or miner evidence.

Shape + cache is Suspicious, not Likely Miner: a Monero node verifying blocks
runs RandomX in light mode too. Cache + miner strings or mining arguments
convicts, as the ~2 GiB dataset does.
"""

import pytest

from minersentry import memscan, pmu
from minersentry.config import Config
from minersentry.scoring import Signal, combine, score_dataset, score_perf

CFG = Config()
MiB = 1024 * 1024
KEYS = ("instructions", "cycles", "llc_refs", "llc_misses", "branches")
# Real windows from bench/pmu_calibration.md (tests/test_perfcounters.py).
RANDOMX_LIGHT = dict(zip(KEYS, (4949935071, 3493425330, 39072010, 10172302, 35571887)))
# The calibration's SHA-256 window with its misses cut to a 75% L3 hit rate,
# which is what the corpus saw when the buffer stayed in L3: light-shaped.
SHA256_ALONE = dict(zip(KEYS, (4537804870, 2670627899, 44861948, 11000000, 29248000)))


def verdict(**scores):
    return combine([Signal(k, v, "") for k, v in scores.items()], CFG)


@pytest.mark.parametrize("size,want", [
    (256 * MiB, True),                  # large pages: exact
    (268_439_552, True),                # measured: C heap, 4 KiB header
    (258 * MiB, True),
    (258 * MiB + 1, False),
    (256 * MiB - 4096, False),
    (2080 * MiB, False),                # the fast-mode dataset is its own signal
])
def test_the_cache_size_window(size, want):
    assert memscan.is_rx_cache_sized(size) is want


def test_linux_maps_find_an_anonymous_private_cache():
    base = 0x7F0000000000
    cache = [(base, base + 268_439_552, "rw-p", "")]
    assert memscan.maps_has_rx_cache(cache)
    assert not memscan.maps_has_rx_cache([(base, base + 268_439_552, "rw-s", "")])
    # A 256 MiB file mapping is somebody's data file, not a computed cache.
    assert not memscan.maps_has_rx_cache([(base, base + 256 * MiB, "r--p", "/data/x.bin")])


def test_the_cache_scores_below_every_existing_dataset_pair():
    s = score_dataset(False, CFG, rx_cache=True)
    assert s.score == CFG.rx_cache_score == 50 and "256 MiB" in s.detail
    assert all(ma > s.score for a, ma, b, mb, _ in CFG.conviction_rules
               if a == "dataset" and b not in ("memory", "cmdline"))
    assert score_dataset(True, CFG, rx_cache=True).score == CFG.dataset_score


def test_the_light_shape_scores_only_beside_the_cache():
    alone = score_perf(RANDOMX_LIGHT, CFG)
    beside = score_perf(RANDOMX_LIGHT, CFG, rx_cache=True)
    assert alone.score == 0 and "not scored" in alone.detail
    assert beside.score == CFG.perf_score_light and "Monero node" in beside.detail


def test_light_mode_with_its_cache_is_suspicious():
    """The miner with nothing else to show: no strings, arguments or pool."""
    assert verdict(cpu=92, perf=50, dataset=50) == (55, "Suspicious")


def test_a_throttled_light_mode_miner_is_still_suspicious():
    assert verdict(cpu=0, perf=50, dataset=50)[1] == "Suspicious"


def test_sha256_hashing_stays_clean():
    """Same shape, no cache: what the corpus measured."""
    assert pmu.classify(SHA256_ALONE, CFG).kind == "light"
    shape = score_perf(SHA256_ALONE, CFG, rx_cache=False)
    assert shape.score == 0
    assert verdict(cpu=92, perf=shape.score, dataset=0)[1] == "Clean"


def test_a_busy_process_with_a_256_mib_buffer_stays_clean():
    """No counters (unelevated, VM, AMD): the region and the load alone."""
    assert verdict(cpu=92, dataset=50)[1] == "Clean"


def test_cache_and_miner_strings_convict_even_throttled():
    assert verdict(cpu=0, memory=100, dataset=50) == (82, "Likely Miner")


def test_cache_and_mining_arguments_convict_even_throttled():
    assert verdict(cpu=0, cmdline=40, dataset=50) == (88, "Likely Miner")


def test_generic_constants_beside_the_cache_do_not_convict():
    """Crypto constants are capped at 24 and must not pair with the cache."""
    assert verdict(cpu=92, memory=24, dataset=50)[1] == "Clean"


# The corpus's 256 MiB numpy jobs hold a cache-sized region; their counter
# windows from the calibration (tests/test_perfcounters.py) are nowhere near
# the light shape, so the region adds nothing to them.
NUMPY_256 = {
    "random gather over 256 MiB": (1460265431, 2656584333, 180565179, 130770941, 253384270),
    "streaming sum over 256 MiB": (3493400799, 2686690056, 291073088, 248460360, 698740375),
}


@pytest.mark.parametrize("label", NUMPY_256)
def test_numpy_over_a_256_mib_array_stays_clean(label):
    shape = score_perf(dict(zip(KEYS, NUMPY_256[label])), CFG, rx_cache=True)
    assert shape.score == 0
    assert verdict(cpu=92, memory=24, perf=shape.score, dataset=50)[1] == "Clean"
