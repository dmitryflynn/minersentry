"""Read-only process-memory fingerprinting for miner artifacts.

A miner can rename its binary, pack itself, or inject into svchost, but it
cannot avoid holding the constants and strings its hashing algorithm needs
in memory. We walk a process's committed, readable regions with
ReadProcessMemory and look for those fingerprints. Nothing is modified.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from dataclasses import dataclass, field

# ---- Fingerprints --------------------------------------------------------
# ASCII/UTF-8 markers that mining software and the stratum protocol leave in
# memory. Matching is case-insensitive on a lowercased copy of each region.
STRING_MARKERS = {
    b"stratum+tcp": ("stratum pool URL scheme", 40),
    b"stratum+ssl": ("stratum pool URL scheme (TLS)", 40),
    b"xmrig": ("XMRig miner identifier", 45),
    # Algorithm NAMES are weak — they appear in crypto libraries, benchmark
    # tools, and even coincidentally in a plain interpreter's memory — so they
    # must never reach the memory conviction/hard-evidence thresholds on their
    # own. Only the stratum/xmrig/pool PROTOCOL strings (near-zero in legit
    # software) carry real weight.
    b"randomx": ("RandomX algorithm name", 10),
    b"rx/0": ("RandomX variant tag", 12),
    b"cryptonight": ("CryptoNight algorithm name", 10),
    b"\"method\":\"login\"": ("stratum login handshake", 40),
    b"\"method\":\"submit\"": ("stratum share submission", 45),
    # A bare `"job_id"` is a JSON key any application with a job queue holds,
    # so it is kept but treated as generic: it can add to a score and cannot
    # lift one past the cap. The stratum login and submit strings, which are
    # specific, still do.
    b"\"job_id\"": ("stratum job payload", 30),
    b"nicehash": ("NiceHash pool reference", 30),
    b"minexmr": ("MineXMR pool reference", 35),
    b"supportxmr": ("SupportXMR pool reference", 35),
    b"donate.ssl": ("miner donation endpoint", 35),
    b"nbminer": ("NBMiner identifier", 40),
    # Not bare "t-rex": that is the name of Chromium's offline dinosaur game
    # and occurs in node.exe, which is an interpreter and never dampened.
    # Harmless while the scan rarely reached a heap; not once it does (#39).
    b"t-rex nvidia": ("T-Rex miner identifier", 30),
    b"phoenixminer": ("PhoenixMiner identifier", 40),
    b"lolminer": ("lolMiner identifier", 40),
    b"ethminer": ("ethminer identifier", 35),
}

# Markers that also show up in crypto libraries, benchmarks and ML stacks. They
# are scored, but on their own they can't lift the memory score past the
# generic cap (see MemScanResult.score); only protocol/brand strings can.
GENERIC_STRING_MARKERS = frozenset({b"randomx", b"rx/0", b"cryptonight",
                                    b"\"job_id\""})

# Binary constants. Keccak/SHA-3 round constant[0] and Blake2b IV word[0] are
# used by RandomX / CryptoNight pipelines; finding them in a non-crypto app is
# a weak-but-real signal, so each is scored low and only matters in aggregate.
BINARY_MARKERS = {
    bytes.fromhex("0100000000000000"): ("Keccak round constant", 12),
    bytes.fromhex("08c9bcf367e6096a"): ("Blake2b IV word 0", 12),
    bytes.fromhex("d728ae22"): ("Argon2/Blake2b mix constant", 8),
}

# Win32 constants
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000                      # not backed by a mapped file
PAGE_READABLE = 0x02 | 0x04 | 0x20 | 0x40  # RO, RW, EXEC_READ, EXEC_RW
PAGE_EXECUTABLE = 0x10 | 0x20 | 0x40 | 0x80  # EXECUTE, _READ, _READWRITE, _WRITECOPY
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01

# Ceiling for a memory score built only from generic cues (big mapping,
# algorithm names, crypto constants). Below scoring's hard_memory (40) so they
# can't convict, and below corrob_nonzero_score (25) so a hashing library's
# Keccak/Blake2b constants don't even corroborate: every TLS stack has them.
GENERIC_SCORE_CAP = 24

IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")


@dataclass
class MemHit:
    label: str
    weight: int
    where: str  # "string" or "binary"
    generic: bool = False  # weak cue (algorithm name / crypto constant)
    # Found inside private, executable memory: code that is not backed by any
    # file on disk. Ordinary software fills that description constantly (every
    # JIT does), so it means nothing on its own — but MINER STRINGS sitting in
    # it do, because a JIT's pages do not contain stratum protocol text.
    injected: bool = False


@dataclass
class MemScanResult:
    pid: int
    scanned: bool = False
    error: str | None = None
    bytes_scanned: int = 0
    regions_scanned: int = 0
    hits: list[MemHit] = field(default_factory=list)
    large_page_dataset: bool = False  # a committed region >= ~2 GiB (RandomX)
    rx_cache_region: bool = False     # a private region the size of RandomX's 256 MiB cache
    injected_hits: int = 0            # markers found in private executable memory
    regions_failed: int = 0
    coverage_status: str = "not_scanned"

    @property
    def score(self) -> int:
        # Strings only. A ~2 GiB region is scored once, as the engine's own
        # `dataset` signal. Adding 30 here as well counted it twice, so the
        # dataset+memory conviction pair (meant to need resident miner
        # STRINGS next to the dataset) fired on one 30-point string: an idle
        # process with a big heap and a single "nicehash" read Likely Miner.
        s = sum(h.weight for h in self.hits)
        # Large mappings, algorithm names and crypto constants also occur in ML.
        has_miner_string = any(h.where == "string" and not h.generic for h in self.hits)
        return min(100 if has_miner_string else GENERIC_SCORE_CAP, s)


if IS_WINDOWS:
    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("__alignment1", wintypes.DWORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("__alignment2", wintypes.DWORD),
        ]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.VirtualQueryEx.restype = ctypes.c_size_t
    _k32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p,
        ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t,
    ]
    _k32.ReadProcessMemory.restype = wintypes.BOOL
    _k32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]


# Keep per-process work bounded so a full-system deep scan stays responsive.
MAX_REGION_READ = 4 * 1024 * 1024          # read at most 4 MiB per region
MAX_BYTES_PER_PROC = 192 * 1024 * 1024     # stop a process after 192 MiB
MAX_OTHER_BYTES = 64 * 1024 * 1024         # images and mapped files, separately
READ_CHUNK = 8 * 1024 * 1024               # one ReadProcessMemory at most
CHUNK_OVERLAP = 64                         # so a marker cannot straddle a seam
MIN_SAMPLE = 4096                          # smallest piece sample_offsets reads


class ReadBudget:
    """How much of a process may be read, kept in two pots.

    One budget used to cover everything readable, in address order, while
    being SIZED from the process's private bytes. So mapped DLL images and
    data files spent it before the heap was reached: a 29 MiB renderer has
    66 MiB readable, a 37 MiB budget ran out in the images, and a page's
    stratum login, job payload and pool URL -- all sitting in the heap -- were
    never read. The promise that a small process "is covered completely" was
    not being kept for any process whose images come first.

    Private memory (heap, stacks, anything not backed by a file) is where a
    program's own runtime data lives and is what the main budget is sized
    for, so it gets that budget to itself. Images and mapped files get a
    separate allowance: a miner's own binary still carries its strings in its
    image, so they are worth reading, but they must not crowd out the heap.
    """

    def __init__(self, private: int, other: int) -> None:
        self.private = max(0, private)
        self.other = max(0, other)

    def left(self, is_private: bool) -> int:
        return self.private if is_private else self.other

    def spend(self, is_private: bool, n: int) -> None:
        if is_private:
            self.private -= n
        else:
            self.other -= n

    @property
    def exhausted(self) -> bool:
        return self.private <= 0 and self.other <= 0


def chunks(offset: int, length: int, chunk: int = READ_CHUNK,
           overlap: int = CHUNK_OVERLAP):
    """Split one read into pieces of at most `chunk`, overlapping slightly.

    Yields (offset, size, fresh) where `fresh` is how many of those bytes have
    not been seen in an earlier piece. A single read used to be as large as
    the per-region cap, and that cap is the whole process for a small one: a
    1 GiB cap meant allocating and copying a 1 GiB buffer per region, and a
    66 MiB process took 100 seconds to read.
    """
    done = 0
    while done < length:
        back = overlap if done else 0
        size = min(chunk, length - done)
        yield offset + done - back, size + back, size
        done += size
LARGE_DATASET_BYTES = 2 * 1024 * 1024 * 1024 - (64 * 1024 * 1024)  # ~2 GiB

# RandomX light mode keeps only its cache: RANDOMX_ARGON_MEMORY (262,144 KiB)
# of Argon2 output. The reference implementation allocates it with the C heap,
# which on Windows is one private region of 256 MiB plus a 4 KiB header page
# (measured: 268,439,552 bytes, with or without the JIT, at 1 and 4 threads);
# with large pages it is exactly 256 MiB. The slack allows for allocators that
# add a header or round up. The size alone is weak evidence (a 256 MiB numpy
# array matches it), so scoring never lets it decide a verdict by itself.
RX_CACHE_BYTES = 256 * 1024 * 1024
RX_CACHE_SLACK = 2 * 1024 * 1024


def is_rx_cache_sized(size: int) -> bool:
    """A region the size of RandomX's light-mode cache. Pure."""
    return RX_CACHE_BYTES <= size <= RX_CACHE_BYTES + RX_CACHE_SLACK


def _wide(marker: bytes) -> bytes:
    """UTF-16LE form of an ASCII marker (how .NET / Win32 W-APIs hold strings)."""
    return marker.decode("ascii").encode("utf-16-le")


_WIDE_MARKERS = {m: _wide(m) for m in STRING_MARKERS}

def _search_chunk(chunk: bytes, result: MemScanResult, seen: set[str],
                  injected: bool = False) -> None:
    """Look for every marker in one chunk.

    Deliberately plain `in` tests: each is C-level two-way search, and a single
    compiled regex alternation over the same literals measured ~7x SLOWER
    (Python's re has no Aho-Corasick, so it retries alternatives per position).
    bytes.lower() only touches ASCII letters, so the zero bytes of a UTF-16LE
    string survive and one lowered copy serves both encodings.
    """
    lowered = chunk.lower()
    for marker, (label, weight) in STRING_MARKERS.items():
        if label in seen:
            continue
        if marker in lowered or (_WIDE_MARKERS.get(marker) or _wide(marker)) in lowered:
            seen.add(label)
            result.hits.append(MemHit(label, weight, "string",
                                      generic=marker in GENERIC_STRING_MARKERS,
                                      injected=injected))
            if injected and marker not in GENERIC_STRING_MARKERS:
                result.injected_hits += 1
    for marker, (label, weight) in BINARY_MARKERS.items():
        if marker in chunk and label not in seen:
            seen.add(label)
            result.hits.append(MemHit(label, weight, "binary", generic=True,
                                      injected=injected))


def budget_for(private_bytes: int, cfg_budget: int, cfg_region: int,
               full_scan_max: int) -> tuple[int, int]:
    """(budget, per-region cap) for a process of this size.

    Content scanning costs ~20 MiB/s (dozens of substring searches per chunk),
    so a flat budget has to be small — and a small budget is exactly what let a
    miner bury its pool URL deeper into one big allocation than the scan ever
    read. A real miner's own footprint is modest (its ~2 GiB RandomX dataset is
    detected by region SIZE, never read), so any process below `full_scan_max`
    is covered completely instead of sampled. Browsers and IDEs, which are the
    expensive ones, keep the bounded sampling.
    """
    if 0 < private_bytes <= full_scan_max:
        whole = private_bytes + (8 * 1024 * 1024)   # slack for growth
        return whole, whole
    return cfg_budget, cfg_region


def sample_offsets(region_size: int, max_total: int, samples: int) -> list[tuple[int, int]]:
    """(offset, length) chunks to read inside one region, spread across it.

    Reading only the first `max_total` bytes of every region meant a marker a
    few MiB into a large allocation was invisible: a miner could bury its pool
    URL past the read window of a single big buffer. The same byte budget is now
    spread over several chunks across the region, so burying a string requires
    hitting the gaps between samples rather than simply being deep.

    A region no larger than the budget is read whole.
    """
    if region_size <= 0 or max_total <= 0:
        return []
    if samples <= 1 or region_size <= max_total:
        return [(0, min(region_size, max_total))]
    chunk = max(MIN_SAMPLE, max_total // samples)
    if region_size <= chunk:
        return [(0, region_size)]
    span = region_size - chunk
    step = span // (samples - 1)
    out, last = [], None
    for i in range(samples):
        off = min(span, i * step)
        if off == last:
            break
        out.append((off, chunk))
        last = off
    return out


def scan_process(pid: int, budget_bytes: int = MAX_BYTES_PER_PROC,
                 max_region_read: int = MAX_REGION_READ,
                 large_dataset_bytes: int = LARGE_DATASET_BYTES,
                 full_walk: bool = True, region_samples: int = 4,
                 other_budget_bytes: int = MAX_OTHER_BYTES) -> MemScanResult:
    """Walk readable committed memory of `pid`, looking for miner fingerprints.

    `budget_bytes` is for private memory; `other_budget_bytes` is a separate
    allowance for images and mapped files. See ReadBudget for why they are
    not one number.

    Dispatches to the Windows (ReadProcessMemory) or Linux (/proc) backend.
    Budgets (per-process cap, per-region read, large-dataset threshold) are
    passed in so the engine can drive them from Config; defaults match the
    module constants.

    `full_walk` (Windows) keeps querying region sizes after the read budget is
    spent, so a ~2 GiB dataset past the first 48 MiB is still noticed. Browsers
    and Electron apps have so many reserved regions that the full walk costs
    5-7 s each, so the engine asks for it only when the process's private bytes
    are big enough to hold a dataset at all.
    """
    if IS_WINDOWS:
        return _scan_windows(pid, budget_bytes, max_region_read, large_dataset_bytes,
                             full_walk, region_samples, other_budget_bytes)
    if IS_LINUX:
        return _scan_linux(pid, budget_bytes, max_region_read, large_dataset_bytes,
                           region_samples, other_budget_bytes)
    r = MemScanResult(pid=pid)
    r.error = "memory scan unsupported on this platform"
    return r


def _scan_windows(pid: int, budget_bytes: int, max_region_read: int,
                  large_dataset_bytes: int, full_walk: bool = True,
                  region_samples: int = 4,
                  other_budget_bytes: int = MAX_OTHER_BYTES) -> MemScanResult:
    result = MemScanResult(pid=pid)
    if pid <= 4:
        result.error = "system process"
        return result

    access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    handle = _k32.OpenProcess(access, False, pid)
    if not handle:
        result.error = f"OpenProcess failed (err {ctypes.get_last_error()}; try running as admin)"
        return result

    seen: set[str] = set()
    try:
        mbi = MEMORY_BASIC_INFORMATION()
        addr = 0
        # sample_offsets() never reads less than 4 KiB at a time, so a small
        # max_region_read must not shrink the buffer below that: a 1,000-byte
        # setting made a 1,064-byte buffer that ReadProcessMemory was asked to
        # fill with 4,160, writing past it into the interpreter's heap. Every
        # read is also clamped to the buffer below.
        buf_len = max(min(max_region_read, READ_CHUNK), MIN_SAMPLE) + CHUNK_OVERLAP
        buf = ctypes.create_string_buffer(buf_len)
        read = ctypes.c_size_t(0)
        budget = ReadBudget(budget_bytes, other_budget_bytes)
        # Walk EVERY region: region sizes are cheap to query, and the ~2 GiB
        # dataset must be noticed even after the read budget is spent (it used
        # to be missed whenever 48 MiB ran out before the walk reached it).
        while True:
            ok = _k32.VirtualQueryEx(handle, ctypes.c_void_p(addr),
                                     ctypes.byref(mbi), ctypes.sizeof(mbi))
            if not ok:
                break
            region_size = mbi.RegionSize or 0x1000
            base = mbi.BaseAddress or 0
            committed = mbi.State == MEM_COMMIT
            readable = bool(mbi.Protect & PAGE_READABLE)
            unbacked_code = (mbi.Type == MEM_PRIVATE
                             and bool(mbi.Protect & PAGE_EXECUTABLE))
            guarded = bool(mbi.Protect & PAGE_GUARD) or mbi.Protect == PAGE_NOACCESS

            if committed and region_size >= large_dataset_bytes:
                result.large_page_dataset = True

            is_private = mbi.Type == MEM_PRIVATE
            if committed and is_private and is_rx_cache_sized(region_size):
                result.rx_cache_region = True
            if committed and readable and not guarded and budget.left(is_private) > 0:
                for off, want in sample_offsets(region_size, max_region_read, region_samples):
                    want = min(want, budget.left(is_private))
                    if want <= 0:
                        break
                    failed = got = False
                    for at, size, fresh in chunks(off, want):
                        if size > buf_len:          # never true; never overflow
                            size = buf_len
                            fresh = min(fresh, size)
                        read.value = 0
                        ok = _k32.ReadProcessMemory(
                            handle, ctypes.c_void_p(base + at), buf, size,
                            ctypes.byref(read))
                        n = min(read.value, size)
                        if not ok or n < size:
                            failed = True
                        if n:
                            got = True
                            _search_chunk(buf.raw[:n], result, seen, unbacked_code)
                            counted = min(fresh, n)
                            result.bytes_scanned += counted
                            budget.spend(is_private, counted)
                        if n < size:
                            break       # the rest of this read is unreadable
                    if failed:
                        result.regions_failed += 1
                    if got:
                        result.regions_scanned += 1

            next_addr = base + region_size
            if next_addr <= addr:
                break
            if budget.exhausted and (
                    result.large_page_dataset or not full_walk):
                break  # nothing left to learn from the rest of the walk
            addr = next_addr
        result.scanned = True
        result.coverage_status = "partial" if result.regions_failed else "bounded"
        if result.regions_failed:
            result.error = f"memory read failed or short in {result.regions_failed} region(s)"
    finally:
        _k32.CloseHandle(handle)
    return result


# -- Linux backend (/proc) --------------------------------------------------
def parse_maps(text: str) -> list[tuple[int, int, str, str]]:
    """Parse the contents of /proc/<pid>/maps into (start, end, perms, path)
    tuples. Pure, so it is unit-testable without a live process."""
    regions: list[tuple[int, int, str, str]] = []
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5 or "-" not in parts[0]:
            continue
        lo, _, hi = parts[0].partition("-")
        try:
            start, end = int(lo, 16), int(hi, 16)
        except ValueError:
            continue
        path = parts[5] if len(parts) >= 6 else ""
        regions.append((start, end, parts[1], path))
    return regions


def maps_has_large_dataset(regions: list[tuple[int, int, str, str]],
                           large_dataset_bytes: int) -> bool:
    """True if any private region is RandomX-dataset-sized (~2 GiB). Pure."""
    return any("p" in perms and (end - start) >= large_dataset_bytes
               for start, end, perms, _path in regions)


def maps_has_rx_cache(regions: list[tuple[int, int, str, str]]) -> bool:
    """True if an anonymous private mapping is RandomX-cache-sized. Pure."""
    return any("p" in perms and not path and is_rx_cache_sized(end - start)
               for start, end, perms, path in regions)


def _scan_linux(pid: int, budget_bytes: int, max_region_read: int,
                large_dataset_bytes: int, region_samples: int = 4,
                other_budget_bytes: int = MAX_OTHER_BYTES) -> MemScanResult:
    result = MemScanResult(pid=pid)
    if pid <= 0:
        result.error = "invalid pid"
        return result
    try:
        with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
            regions = parse_maps(f.read())
    except FileNotFoundError:
        result.error = "no such process"
        return result
    except PermissionError:
        result.error = "permission denied (need same user / CAP_SYS_PTRACE / root)"
        return result
    except OSError as e:
        result.error = f"maps read failed: {e}"
        return result

    # The large-dataset flag comes from region SIZES in maps alone, so it is set
    # even when we lack permission to read the bytes.
    result.large_page_dataset = maps_has_large_dataset(regions, large_dataset_bytes)
    result.rx_cache_region = maps_has_rx_cache(regions)

    seen: set[str] = set()
    try:
        mem = open(f"/proc/{pid}/mem", "rb", buffering=0)
    except (PermissionError, OSError) as e:
        result.scanned = True  # maps-based large_dataset flag still valid
        result.coverage_status = "partial"
        result.error = f"mem read unavailable: {e}"
        return result
    budget = ReadBudget(budget_bytes, other_budget_bytes)
    try:
        for start, end, perms, _path in regions:  # noqa: B007 - path used below
            if budget.exhausted:
                break  # budget spent; large_dataset flag already set from maps
            if "r" not in perms:
                continue
            # anonymous (no pathname) and executable: code with no file behind it
            unbacked_code = "x" in perms and not _path
            # [heap], [stack] and unnamed mappings are the process's own data;
            # anything with a real path is a file somebody mapped.
            is_private = not _path or _path.startswith("[")
            if budget.left(is_private) <= 0:
                continue
            for off, want in sample_offsets(end - start, max_region_read, region_samples):
                want = min(want, budget.left(is_private))
                if want <= 0:
                    break
                failed = got = False
                for at, size, fresh in chunks(off, want):
                    try:
                        mem.seek(start + at)
                        data = mem.read(size)
                    except (OSError, ValueError, OverflowError):
                        failed = True
                        break
                    if len(data) < size:
                        failed = True
                    if data:
                        got = True
                        _search_chunk(data, result, seen, unbacked_code)
                        counted = min(fresh, len(data))
                        result.bytes_scanned += counted
                        budget.spend(is_private, counted)
                    if len(data) < size:
                        break
                if failed:
                    result.regions_failed += 1
                if got:
                    result.regions_scanned += 1
        result.scanned = True
        result.coverage_status = "partial" if result.regions_failed else "bounded"
        if result.regions_failed:
            result.error = f"memory read failed or short in {result.regions_failed} region(s)"
    finally:
        mem.close()
    return result
