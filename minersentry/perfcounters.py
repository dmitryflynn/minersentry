"""Per-process hardware performance counters (Linux, user-mode).

The counters `pmu.py` judges a process by: instructions, cycles, LLC
references, LLC misses and branches. RandomX runs straight-line JIT code with
heavy L3 traffic that mostly hits, a shape ordinary programs do not have and
throttling does not change (see pmu.py for the measurements).

On Linux these are readable in **user mode with no driver** via
`perf_event_open` (subject to /proc/sys/kernel/perf_event_paranoid). The
generic CACHE_REFERENCES / CACHE_MISSES events are the last-level cache on
Intel, the same events the Windows backend (etwpmc.py) asks ETW for.
Everything is best-effort: if perf is unavailable or not permitted, this
degrades to `None` and the signal simply does not contribute.

Unverified on real hardware so far: no Linux machine with PMU access was
available, so the group read is tested against constructed data only.
"""

from __future__ import annotations

import ctypes
import os
import platform
import struct
import sys
import time

IS_LINUX = sys.platform.startswith("linux")

# perf_event_open constants (from <linux/perf_event.h>)
_PERF_TYPE_HARDWARE = 0
_PERF_COUNT_HW_CPU_CYCLES = 0
_PERF_COUNT_HW_INSTRUCTIONS = 1
_PERF_COUNT_HW_CACHE_REFERENCES = 2
_PERF_COUNT_HW_CACHE_MISSES = 3
_PERF_COUNT_HW_BRANCH_INSTRUCTIONS = 4
_PERF_FORMAT_GROUP = 1 << 3

# Group members after the instructions leader, in read order, and the names
# pmu.py knows them by. All five must be scheduled together or the group
# reads zero, which counts as no data.
_GROUP = (("cycles", _PERF_COUNT_HW_CPU_CYCLES),
          ("llc_refs", _PERF_COUNT_HW_CACHE_REFERENCES),
          ("llc_misses", _PERF_COUNT_HW_CACHE_MISSES),
          ("branches", _PERF_COUNT_HW_BRANCH_INSTRUCTIONS))
_KEYS = ("instructions",) + tuple(k for k, _c in _GROUP)

# The perf_event_open syscall number is architecture-specific. Pick by machine;
# unknown architectures get None and the signal simply degrades to a no-op.
_SYSCALL_NR = {
    "x86_64": 298, "amd64": 298,
    "i386": 336, "i686": 336, "i586": 336, "x86": 336,
    "aarch64": 241, "arm64": 241,
    "armv7l": 364, "armv6l": 364, "armv8l": 364,
    "ppc64le": 319, "ppc64": 319,
    "s390x": 331,
    "riscv64": 241,
}
__NR_perf_event_open = _SYSCALL_NR.get(platform.machine().lower()) if IS_LINUX else None


def paranoid_level() -> int | None:
    """Value of /proc/sys/kernel/perf_event_paranoid (gates access), or None."""
    try:
        with open("/proc/sys/kernel/perf_event_paranoid", "r") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def available() -> bool:
    """True if per-process counters can plausibly be opened here."""
    if not IS_LINUX or __NR_perf_event_open is None:
        return False
    lvl = paranoid_level()
    # <=2 allows per-process (own) counters; root/CAP_PERFMON (<=0) allows others.
    return lvl is not None and lvl <= 2


if IS_LINUX:
    class _perf_event_attr(ctypes.Structure):
        _fields_ = [
            ("type", ctypes.c_uint32), ("size", ctypes.c_uint32),
            ("config", ctypes.c_uint64), ("sample_period", ctypes.c_uint64),
            ("sample_type", ctypes.c_uint64), ("read_format", ctypes.c_uint64),
            ("flags", ctypes.c_uint64),
            ("wakeup", ctypes.c_uint32), ("bp_type", ctypes.c_uint32),
            ("bp_addr", ctypes.c_uint64), ("bp_len", ctypes.c_uint64),
        ]

    _libc = ctypes.CDLL(None, use_errno=True)
    _libc.syscall.restype = ctypes.c_long  # else the 64-bit return is truncated

    # flag bits in the attr bitfield: disabled | exclude_kernel | exclude_hv
    _ATTR_FLAGS = (1 << 0) | (1 << 5) | (1 << 6)

    def _open(config: int, pid: int, group_fd: int, read_group: bool) -> int:
        attr = _perf_event_attr()
        attr.type = _PERF_TYPE_HARDWARE
        attr.size = ctypes.sizeof(_perf_event_attr)
        attr.config = config
        attr.read_format = _PERF_FORMAT_GROUP if read_group else 0
        attr.flags = _ATTR_FLAGS
        # perf_event_open(attr, pid, cpu=-1, group_fd, flags=0)
        fd = _libc.syscall(__NR_perf_event_open, ctypes.byref(attr),
                           ctypes.c_int(pid), ctypes.c_int(-1),
                           ctypes.c_int(group_fd), ctypes.c_ulong(0))
        return fd


_MAX_THREADS = 64    # cap the counters opened per process (5 fds per thread)


def thread_ids(pid: int) -> list[int]:
    """Thread IDs of `pid` from /proc/<pid>/task (main thread first)."""
    try:
        tids = sorted(int(t) for t in os.listdir(f"/proc/{pid}/task") if t.isdecimal())
    except OSError:
        return []
    if pid in tids:
        tids.remove(pid)
        tids.insert(0, pid)
    return tids[:_MAX_THREADS]


def counts_from_group_reads(raws: list[bytes]) -> dict | None:
    """Sum PERF_FORMAT_GROUP reads (nr, then one value per counter) across
    threads, keyed as pmu.py expects. Pure."""
    n = len(_KEYS)
    size = 8 * (1 + n)
    totals = [0] * n
    for raw in raws:
        if len(raw) < size:
            continue
        nr, *values = struct.unpack("<" + "Q" * (1 + n), raw[:size])
        if nr < n:
            continue
        for i, v in enumerate(values):
            totals[i] += v
    if totals[0] == 0:
        return None
    return dict(zip(_KEYS, totals))


def sample_counts(pid: int, interval: float = 0.3) -> dict | None:
    """Count instructions, cycles, LLC references/misses and branches for
    `pid` over `interval` seconds, or None if the counters could not be read.

    perf_event_open(pid, cpu=-1) counts ONE thread (the one whose TID is
    `pid`), not the process; `inherit` only covers threads created later. A
    miner hashes in worker threads while its main thread idles, so a counter
    group is opened on every thread in /proc/<pid>/task and summed, which is
    what `perf stat -p` does."""
    if not IS_LINUX or __NR_perf_event_open is None:
        return None
    PERF_EVENT_IOC_RESET = 0x2403
    PERF_EVENT_IOC_ENABLE = 0x2400
    PERF_EVENT_IOC_DISABLE = 0x2401
    import fcntl
    groups: list[list[int]] = []
    try:
        for tid in thread_ids(pid):
            lead = _open(_PERF_COUNT_HW_INSTRUCTIONS, tid, -1, True)
            if lead < 0:
                continue
            fds = [lead]
            for _key, config in _GROUP:
                fd = _open(config, tid, lead, True)
                if fd < 0:
                    break
                fds.append(fd)
            if len(fds) != 1 + len(_GROUP):
                for fd in fds:
                    os.close(fd)
                continue
            groups.append(fds)
        if not groups:
            return None
        for fds in groups:
            fcntl.ioctl(fds[0], PERF_EVENT_IOC_RESET, 1)   # 1 = PERF_IOC_FLAG_GROUP
            fcntl.ioctl(fds[0], PERF_EVENT_IOC_ENABLE, 1)
        time.sleep(interval)
        raws = []
        for fds in groups:
            fcntl.ioctl(fds[0], PERF_EVENT_IOC_DISABLE, 1)
            raws.append(os.read(fds[0], 8 * (1 + len(_KEYS))))
        return counts_from_group_reads(raws)
    except Exception:  # noqa: BLE001 - telemetry must never crash a scan
        return None
    finally:
        for fds in groups:
            for fd in reversed(fds):
                try:
                    os.close(fd)
                except OSError:
                    pass
