r"""Per-process hardware performance counters on Windows, through ETW (#19).

The counters `pmu.py` judges a process by (instructions, cycles, LLC
references, LLC misses, branches) catch RandomX by the shape of its work,
which throttling does not change. Linux reads them with `perf_event_open`
(perfcounters.py). Windows has no user-mode equivalent, and the old
assessment was that it needed a driver.

It needs no driver. The kernel can attach CPU performance counters to its own
trace events (`TracePmcCounterListInfo` + `TracePmcEventListInfo`, the
mechanism behind `wpr -pmcsources` and xperf's "PMC on CSwitch"). With the
counters attached to context switches, every switch event carries the
counter values of the CPU it happened on, so the difference from the
previous switch on that CPU is exactly what the thread being switched OUT
did during its turn. Summed per process over a short window, that is the
same set of totals Linux produces, and the scoring is shared.

Measured working on an Intel i7-12700H with virtualization-based security
running, which was the configuration expected to hide the counters.

Limits, stated plainly:

- **Administrator only.** Starting a kernel trace session needs it. The
  SYSTEM watcher (`minersentry-service --install`) and an elevated GUI get the
  signal; an unelevated session reports it as unavailable, never as clean.
- **Counters can be unavailable.** A virtual machine without PMU passthrough,
  or a profiler that already holds the counters, leaves only the timer
  source. That is detected and reported, never guessed at.
- **One short window per deep sweep**, covering every candidate at once, not
  continuous: a context-switch trace is tens of thousands of events a second,
  and it is consumed in Python.
"""

from __future__ import annotations

import ctypes
import struct
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field

IS_WINDOWS = sys.platform == "win32"

SESSION_NAME = "MinerSentry PMC"

# Profile sources, found by NAME at run time: the numeric IDs above the
# classic KPROFILE_SOURCE range are assigned per CPU model. Each counter lists
# acceptable names, best first. The fixed-function counters are preferred for
# instructions and cycles so they do not use up programmable ones.
COUNTERS: dict[str, tuple[str, ...]] = {
    "instructions": ("InstructionsRetiredFixed", "InstructionRetired"),
    "cycles": ("UnhaltedCoreCyclesFixed", "UnhaltedCoreCycles", "TotalCycles"),
    "llc_refs": ("LLCReference",),
    "llc_misses": ("LLCMisses",),
    "branches": ("BranchInstructionRetired", "BranchInstructions"),
}

# ETW constants
_WNODE_FLAG_TRACED_GUID = 0x00020000
_EVENT_TRACE_REAL_TIME_MODE = 0x00000100
_EVENT_TRACE_SYSTEM_LOGGER_MODE = 0x02000000
_EVENT_TRACE_FLAG_CSWITCH = 0x00000010
_EVENT_TRACE_CONTROL_STOP = 1
_PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
_PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
_INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF
_ERROR_ACCESS_DENIED = 5

# TRACE_INFO_CLASS
_TraceSystemTraceEnableFlagsInfo = 4
_TraceProfileSourceListInfo = 7
_TracePmcEventListInfo = 8
_TracePmcCounterListInfo = 9

_EVENT_HEADER_EXT_TYPE_PMC_COUNTERS = 0x0008

# Offsets into EVENT_RECORD (x64) and EVENT_HEADER_EXTENDED_DATA_ITEM.
_REC_HEAD = 104              # bytes read per event: header up to UserData
_OFF_PROVIDER = 24           # EVENT_HEADER.ProviderId, 16 bytes
_OFF_OPCODE = 45             # EVENT_HEADER.EventDescriptor.Opcode
_REC_TAIL = struct.Struct("<HxxHHQQ")   # @80: ProcessorIndex, LoggerId(skip),
#                                         ExtendedDataCount, UserDataLength,
#                                         ExtendedData, UserData
_OFF_TAIL = 80
_EXT_LAYOUT = struct.Struct("<xxHxxHQ")   # ExtType, DataSize, DataPtr
_EXT_SIZE = 16

# The classic kernel Thread provider; opcode 36 is CSwitch.
THREAD_GUID = uuid.UUID("3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c")
CSWITCH_OPCODE = 36


# == pure parts ===============================================================
def parse_profile_sources(buf: bytes) -> dict[str, int]:
    """PROFILE_SOURCE_INFO list -> {name: source id}. Pure.

    Each entry: NextEntryOffset u32, Source u32, MinInterval u32,
    MaxInterval u32, Reserved u64, then a NUL-terminated UTF-16 name.
    """
    out: dict[str, int] = {}
    pos = 0
    seen = set()
    while 0 <= pos <= len(buf) - 24 and pos not in seen:
        seen.add(pos)
        nxt, source = struct.unpack_from("<II", buf, pos)
        name_at = pos + 24
        end = name_at
        while end + 1 < len(buf) and buf[end:end + 2] != b"\0\0":
            end += 2
        name = buf[name_at:end].decode("utf-16-le", errors="replace")
        if name:
            out[name] = source
        if nxt == 0:
            break
        pos += nxt
    return out


def pick_sources(available: dict[str, int], wanted=None
                 ) -> tuple[tuple[str, ...], tuple[int, ...]] | None:
    """(counter keys, source ids) for every counter in `wanted`, or None if
    any of them is missing. Pure."""
    wanted = COUNTERS if wanted is None else wanted
    keys, ids = [], []
    for key, names in wanted.items():
        source = next((available[n] for n in names if n in available), None)
        if source is None:
            return None
        keys.append(key)
        ids.append(source)
    return tuple(keys), tuple(ids)


@dataclass
class Accumulator:
    """Turns per-CPU counter snapshots at context switches into per-thread
    totals. Pure, so it is tested without a trace.

    At a switch on CPU c the counters read what CPU c has counted so far. The
    difference from the previous switch on c is what ran in between, which is
    the thread being switched out (`old_tid`).
    """
    last: dict[int, tuple[int, ...]] = field(default_factory=dict)
    totals: dict[int, list[int]] = field(default_factory=dict)
    events: int = 0
    skipped: int = 0

    def feed(self, cpu: int, old_tid: int, counters: tuple[int, ...]) -> None:
        self.events += 1
        prev = self.last.get(cpu)
        self.last[cpu] = counters
        if prev is None or len(prev) != len(counters):
            return
        deltas = [c - p for c, p in zip(counters, prev)]
        if any(d < 0 for d in deltas):
            self.skipped += 1          # counter wrapped or was reprogrammed
            return
        if old_tid == 0:
            return                     # the idle thread
        total = self.totals.get(old_tid)
        if total is None:
            self.totals[old_tid] = deltas
        else:
            for i, d in enumerate(deltas):
                total[i] += d


# == the trace ================================================================
def counts_by_pid(totals: dict[int, list[int]],
                  tid_to_pid: dict[int, int]) -> dict[int, tuple[int, ...]]:
    """Per-thread counter totals summed per process. Pure."""
    out: dict[int, list[int]] = {}
    for tid, values in totals.items():
        pid = tid_to_pid.get(tid)
        if pid is None:
            continue
        acc = out.setdefault(pid, [0] * len(values))
        for i, v in enumerate(values):
            acc[i] += v
    return {pid: tuple(v) for pid, v in out.items()}


@dataclass
class Sample:
    """What one window measured. `counts` maps a PID to {counter: total};
    it is empty when `error` says why."""
    counts: dict[int, dict[str, int]] = field(default_factory=dict)
    error: str = ""
    events: int = 0
    interval: float = 0.0
    keys: tuple[str, ...] = ()


if IS_WINDOWS:
    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

        @classmethod
        def of(cls, u: uuid.UUID) -> "_GUID":
            return cls.from_buffer_copy(u.bytes_le)

    class _WNODE_HEADER(ctypes.Structure):
        _fields_ = [("BufferSize", wintypes.ULONG), ("ProviderId", wintypes.ULONG),
                    ("HistoricalContext", ctypes.c_uint64),
                    ("TimeStamp", ctypes.c_int64), ("Guid", _GUID),
                    ("ClientContext", wintypes.ULONG), ("Flags", wintypes.ULONG)]

    class _EVENT_TRACE_PROPERTIES(ctypes.Structure):
        _fields_ = [("Wnode", _WNODE_HEADER), ("BufferSize", wintypes.ULONG),
                    ("MinimumBuffers", wintypes.ULONG), ("MaximumBuffers", wintypes.ULONG),
                    ("MaximumFileSize", wintypes.ULONG), ("LogFileMode", wintypes.ULONG),
                    ("FlushTimer", wintypes.ULONG), ("EnableFlags", wintypes.ULONG),
                    ("AgeLimit", wintypes.LONG), ("NumberOfBuffers", wintypes.ULONG),
                    ("FreeBuffers", wintypes.ULONG), ("EventsLost", wintypes.ULONG),
                    ("BuffersWritten", wintypes.ULONG), ("LogBuffersLost", wintypes.ULONG),
                    ("RealTimeBuffersLost", wintypes.ULONG),
                    ("LoggerThreadId", wintypes.HANDLE),
                    ("LogFileNameOffset", wintypes.ULONG),
                    ("LoggerNameOffset", wintypes.ULONG)]

    _NAME_ROOM = 1024     # bytes after the struct for the logger name

    class _PropsBuffer(ctypes.Structure):
        _fields_ = [("props", _EVENT_TRACE_PROPERTIES),
                    ("names", ctypes.c_ubyte * _NAME_ROOM)]

    class _EVENT_DESCRIPTOR(ctypes.Structure):
        _fields_ = [("Id", ctypes.c_ushort), ("Version", ctypes.c_ubyte),
                    ("Channel", ctypes.c_ubyte), ("Level", ctypes.c_ubyte),
                    ("Opcode", ctypes.c_ubyte), ("Task", ctypes.c_ushort),
                    ("Keyword", ctypes.c_uint64)]

    class _EVENT_HEADER(ctypes.Structure):
        _fields_ = [("Size", ctypes.c_ushort), ("HeaderType", ctypes.c_ushort),
                    ("Flags", ctypes.c_ushort), ("EventProperty", ctypes.c_ushort),
                    ("ThreadId", wintypes.ULONG), ("ProcessId", wintypes.ULONG),
                    ("TimeStamp", ctypes.c_int64), ("ProviderId", _GUID),
                    ("EventDescriptor", _EVENT_DESCRIPTOR),
                    ("ProcessorTime", ctypes.c_uint64), ("ActivityId", _GUID)]

    class _ETW_BUFFER_CONTEXT(ctypes.Structure):
        _fields_ = [("ProcessorIndex", ctypes.c_ushort), ("LoggerId", ctypes.c_ushort)]

    class _EXT_ITEM(ctypes.Structure):
        _fields_ = [("Reserved1", ctypes.c_ushort), ("ExtType", ctypes.c_ushort),
                    ("Linkage", ctypes.c_ushort), ("DataSize", ctypes.c_ushort),
                    ("DataPtr", ctypes.c_uint64)]

    class _EVENT_RECORD(ctypes.Structure):
        _fields_ = [("EventHeader", _EVENT_HEADER),
                    ("BufferContext", _ETW_BUFFER_CONTEXT),
                    ("ExtendedDataCount", ctypes.c_ushort),
                    ("UserDataLength", ctypes.c_ushort),
                    ("ExtendedData", ctypes.POINTER(_EXT_ITEM)),
                    ("UserData", ctypes.c_void_p),
                    ("UserContext", ctypes.c_void_p)]

    # The record arrives as a bare address: building an _EVENT_RECORD for
    # each of tens of thousands of events a second cost ~3 CPU-seconds a
    # window. The callback reads the fields it needs at these offsets
    # (checked against the structures in the tests).
    _CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p)

    class _EVENT_TRACE_LOGFILEW(ctypes.Structure):
        # Only the fields this module sets are named; the rest is padding of
        # the right size, laid out per evntrace.h on x64.
        _fields_ = [("LogFileName", wintypes.LPWSTR), ("LoggerName", wintypes.LPWSTR),
                    ("CurrentTime", ctypes.c_int64), ("BuffersRead", wintypes.ULONG),
                    ("ProcessTraceMode", wintypes.ULONG),
                    ("CurrentEvent", ctypes.c_ubyte * 88),        # EVENT_TRACE
                    ("LogfileHeader", ctypes.c_ubyte * 280),      # TRACE_LOGFILE_HEADER
                    ("BufferCallback", ctypes.c_void_p),
                    ("BufferSize", wintypes.ULONG), ("Filled", wintypes.ULONG),
                    ("EventsLost", wintypes.ULONG),
                    ("EventRecordCallback", _CALLBACK),
                    ("IsKernelTrace", wintypes.ULONG),
                    ("Context", ctypes.c_void_p)]

    class _CLASSIC_EVENT_ID(ctypes.Structure):
        _fields_ = [("EventGuid", _GUID), ("Type", ctypes.c_ubyte),
                    ("Reserved", ctypes.c_ubyte * 7)]

    _adv = ctypes.WinDLL("advapi32", use_last_error=True)
    _adv.StartTraceW.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.LPCWSTR,
                                 ctypes.c_void_p]
    _adv.StartTraceW.restype = wintypes.ULONG
    _adv.ControlTraceW.argtypes = [ctypes.c_uint64, wintypes.LPCWSTR, ctypes.c_void_p,
                                   wintypes.ULONG]
    _adv.ControlTraceW.restype = wintypes.ULONG
    _adv.TraceSetInformation.argtypes = [ctypes.c_uint64, ctypes.c_int, ctypes.c_void_p,
                                         wintypes.ULONG]
    _adv.TraceSetInformation.restype = wintypes.ULONG
    _adv.TraceQueryInformation.argtypes = [ctypes.c_uint64, ctypes.c_int, ctypes.c_void_p,
                                           wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
    _adv.TraceQueryInformation.restype = wintypes.ULONG
    _adv.OpenTraceW.argtypes = [ctypes.POINTER(_EVENT_TRACE_LOGFILEW)]
    _adv.OpenTraceW.restype = ctypes.c_uint64
    _adv.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), wintypes.ULONG,
                                  ctypes.c_void_p, ctypes.c_void_p]
    _adv.ProcessTrace.restype = wintypes.ULONG
    _adv.CloseTrace.argtypes = [ctypes.c_uint64]
    _adv.CloseTrace.restype = wintypes.ULONG

    def _props() -> "_PropsBuffer":
        buf = _PropsBuffer()
        p = buf.props
        p.Wnode.BufferSize = ctypes.sizeof(buf)
        p.Wnode.Flags = _WNODE_FLAG_TRACED_GUID
        p.Wnode.ClientContext = 1                  # QPC timestamps
        p.Wnode.Guid = _GUID.of(uuid.uuid4())
        p.LogFileMode = _EVENT_TRACE_REAL_TIME_MODE | _EVENT_TRACE_SYSTEM_LOGGER_MODE
        p.BufferSize = 256                         # KB
        p.MinimumBuffers = 64
        p.MaximumBuffers = 256
        p.FlushTimer = 1
        p.LoggerNameOffset = ctypes.sizeof(_EVENT_TRACE_PROPERTIES)
        return buf

    def _stop(name: str) -> None:
        buf = _props()
        _adv.ControlTraceW(0, name, ctypes.byref(buf), _EVENT_TRACE_CONTROL_STOP)


def available() -> bool:
    """Could a sample run here: Windows, elevated, and the counters offered."""
    if not IS_WINDOWS:
        return False
    from .quarantine import is_elevated
    return is_elevated() and pick_sources(profile_sources()) is not None


def profile_sources() -> dict[str, int]:
    """The CPU counters this machine offers ETW, by name. Empty when none can
    be listed (not Windows, or the query is refused)."""
    if not IS_WINDOWS:
        return {}
    size = wintypes.ULONG(0)
    buf = ctypes.create_string_buffer(64 * 1024)
    rc = _adv.TraceQueryInformation(0, _TraceProfileSourceListInfo, buf,
                                    ctypes.sizeof(buf), ctypes.byref(size))
    if rc != 0:
        return {}
    return parse_profile_sources(buf.raw[:size.value or ctypes.sizeof(buf)])


def sample(tid_to_pid, interval: float = 1.0, wanted=None) -> Sample:
    """Count LLC misses and instructions per thread for `interval` seconds.

    `tid_to_pid` is called with no arguments after the window and returns the
    thread-to-process map to attribute with, so threads that started during
    the window are included.
    """
    if not IS_WINDOWS:
        return Sample(error="Windows only")
    picked = pick_sources(profile_sources(), wanted)
    if picked is None:
        return Sample(error="this CPU does not offer ETW the counters needed (a "
                            "VM without PMU passthrough, or the counters are "
                            "held by another profiler)")
    keys, sources = picked
    acc = Accumulator()
    thread_key = bytes(THREAD_GUID.bytes_le)
    n_counters = len(sources)

    string_at = ctypes.string_at
    values_of = struct.Struct(f"<{n_counters}Q")

    def on_event(addr) -> None:
        try:
            head = string_at(addr, _REC_HEAD)
            if head[_OFF_OPCODE] != CSWITCH_OPCODE:
                return
            if head[_OFF_PROVIDER:_OFF_PROVIDER + 16] != thread_key:
                return
            cpu, n_ext, ud_len, ext, user = _REC_TAIL.unpack_from(head, _OFF_TAIL)
            if ud_len < 8 or not n_ext:
                return
            for i in range(n_ext):
                ext_type, size, data = _EXT_LAYOUT.unpack(
                    string_at(ext + i * _EXT_SIZE, _EXT_SIZE))
                if ext_type != _EVENT_HEADER_EXT_TYPE_PMC_COUNTERS:
                    continue
                if size < values_of.size:
                    return
                values = values_of.unpack(string_at(data, values_of.size))
                old_tid = int.from_bytes(string_at(user + 4, 4), "little")
                acc.feed(cpu, old_tid, values)
                return
        except Exception:  # noqa: BLE001 - never raise into ProcessTrace
            return

    lock = _MachineLock()
    if not lock.acquire():
        return Sample(error="another MinerSentry is reading the counters right now")
    try:
        return _run_window(on_event, acc, keys, sources, tid_to_pid, interval)
    finally:
        lock.release()


# Callbacks whose ProcessTrace thread would not stop. Windows still holds a
# pointer to each; freeing it would crash the process the next time an event
# arrived, so they are kept for the life of the process.
_ORPHANS: list = []


def _run_window(on_event, acc, keys, sources, tid_to_pid, interval) -> Sample:
    callback = _CALLBACK(on_event)
    _stop(SESSION_NAME)                  # a session left by a crashed run
    handle = ctypes.c_uint64(0)
    props = _props()
    rc = _adv.StartTraceW(ctypes.byref(handle), SESSION_NAME, ctypes.byref(props))
    if rc != 0:
        why = "needs Administrator" if rc == _ERROR_ACCESS_DENIED else f"error {rc}"
        return Sample(error=f"could not start the kernel trace: {why}")
    consumer = ctypes.c_uint64(_INVALID_PROCESSTRACE_HANDLE)
    logfile = None
    worker = None
    try:
        counters = (wintypes.ULONG * len(sources))(*sources)
        rc = _adv.TraceSetInformation(handle.value, _TracePmcCounterListInfo, counters,
                                      ctypes.sizeof(counters))
        if rc != 0:
            return Sample(error=f"the counters could not be attached (error {rc})")
        event = _CLASSIC_EVENT_ID(EventGuid=_GUID.of(THREAD_GUID), Type=CSWITCH_OPCODE)
        rc = _adv.TraceSetInformation(handle.value, _TracePmcEventListInfo,
                                      ctypes.byref(event), ctypes.sizeof(event))
        if rc != 0:
            return Sample(error=f"the counters could not be tied to context "
                                f"switches (error {rc})")
        masks = (wintypes.ULONG * 8)(_EVENT_TRACE_FLAG_CSWITCH)
        rc = _adv.TraceSetInformation(handle.value, _TraceSystemTraceEnableFlagsInfo,
                                      masks, ctypes.sizeof(masks))
        if rc != 0:
            return Sample(error=f"context-switch events could not be enabled "
                                f"(error {rc})")
        logfile = _EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = SESSION_NAME
        logfile.ProcessTraceMode = (_PROCESS_TRACE_MODE_REAL_TIME
                                    | _PROCESS_TRACE_MODE_EVENT_RECORD)
        logfile.EventRecordCallback = callback
        consumer.value = _adv.OpenTraceW(ctypes.byref(logfile))
        if consumer.value == _INVALID_PROCESSTRACE_HANDLE:
            return Sample(error=f"could not open the trace (error "
                                f"{ctypes.get_last_error()})")
        worker = threading.Thread(
            target=lambda: _adv.ProcessTrace(ctypes.byref(consumer), 1, None, None),
            daemon=True, name="minersentry-etwpmc")
        worker.start()
        time.sleep(interval)
    finally:
        # Stopping the session flushes its last buffers to the consumer and
        # then ends ProcessTrace by itself. Closing the consumer first would
        # throw away whatever was still in flight.
        _adv.ControlTraceW(handle.value, None, ctypes.byref(_props()),
                           _EVENT_TRACE_CONTROL_STOP)
        if worker is not None:
            # A real-time consumer does not always notice the stop by itself;
            # waiting it out cost ~6 s per window. Give the last buffers a
            # moment, then CloseTrace, which makes ProcessTrace return.
            worker.join(timeout=0.5)
        if consumer.value != _INVALID_PROCESSTRACE_HANDLE:
            _adv.CloseTrace(consumer.value)
        if worker is not None:
            worker.join(timeout=5)
    if worker is not None and worker.is_alive():
        # Still delivering events: its totals are being written as we would
        # read them, and the callback must outlive this function.
        _ORPHANS.append((callback, logfile, consumer, acc))
        return Sample(error="the trace did not stop in time; this window is discarded")
    if acc.events == 0:
        return Sample(error="the trace delivered no context switches with counters")
    counts = {pid: dict(zip(keys, values))
              for pid, values in counts_by_pid(acc.totals, tid_to_pid()).items()}
    return Sample(counts=counts, events=acc.events, interval=interval, keys=keys)


# The private namespace the counter lock lives in, opened once per process
# and kept open: a second open of it from the same process fails.
_NAMESPACE = None
_NAMESPACE_LOCK = threading.Lock()
namespace_error = 0          # the last Windows error opening it, for diagnosis


def _admin_namespace():
    """A handle to the "MinerSentry" private namespace, bounded by the
    Administrators group, or None. Created by the first copy, opened by the
    rest."""
    global _NAMESPACE, namespace_error
    with _NAMESPACE_LOCK:
        if _NAMESPACE:
            return _NAMESPACE
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32.CreateBoundaryDescriptorW.restype = wintypes.HANDLE
        k32.CreateBoundaryDescriptorW.argtypes = [wintypes.LPCWSTR, wintypes.ULONG]
        k32.AddSIDToBoundaryDescriptor.argtypes = [ctypes.POINTER(wintypes.HANDLE),
                                                   ctypes.c_void_p]
        k32.DeleteBoundaryDescriptor.argtypes = [wintypes.HANDLE]
        k32.CreatePrivateNamespaceW.restype = wintypes.HANDLE
        k32.CreatePrivateNamespaceW.argtypes = [ctypes.c_void_p, wintypes.HANDLE,
                                                wintypes.LPCWSTR]
        k32.OpenPrivateNamespaceW.restype = wintypes.HANDLE
        k32.OpenPrivateNamespaceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR]
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        adv.CreateWellKnownSid.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.POINTER(wintypes.DWORD)]

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                        ("bInheritHandle", wintypes.BOOL)]
        boundary = wintypes.HANDLE(k32.CreateBoundaryDescriptorW(_MachineLock.NAMESPACE, 0))
        if not boundary:
            namespace_error = ctypes.get_last_error()
            return None
        try:
            sid = ctypes.create_string_buffer(68)             # SECURITY_MAX_SID_SIZE
            size = wintypes.DWORD(68)
            WinBuiltinAdministratorsSid = 26
            if (not adv.CreateWellKnownSid(WinBuiltinAdministratorsSid, None, sid,
                                           ctypes.byref(size))
                    or not k32.AddSIDToBoundaryDescriptor(ctypes.byref(boundary), sid)):
                namespace_error = ctypes.get_last_error()
                return None
            sd = ctypes.c_void_p()
            if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    _MachineLock.SDDL, 1, ctypes.byref(sd), None):
                namespace_error = ctypes.get_last_error()
                return None
            try:
                sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd, False)
                ns = k32.CreatePrivateNamespaceW(ctypes.byref(sa), boundary,
                                                 _MachineLock.NAMESPACE)
                if not ns:
                    namespace_error = ctypes.get_last_error()
            finally:
                k32.LocalFree(sd)
            if not ns:                                     # another copy made it
                ns = k32.OpenPrivateNamespaceW(boundary, _MachineLock.NAMESPACE)
                if not ns:
                    namespace_error = ctypes.get_last_error()
                    return None
            _NAMESPACE = ns
            return ns
        finally:
            k32.DeleteBoundaryDescriptor(boundary)


class _MachineLock:
    """One sampler per machine.

    Every window first stops any session left under SESSION_NAME by a crashed
    run. Without this lock, the SYSTEM watcher and an elevated GUI sampling at
    the same moment each stopped the other's live trace. A mutex owned by a
    process that died is handed on (WAIT_ABANDONED), so a crash cannot wedge it.

    The mutex lives in a private namespace whose boundary is the
    Administrators group. It used to be Global\\MinerSentry-PMC, and any
    user may create objects in Global\\: a program running as the user that
    created that mutex and held it kept the watcher from ever sampling, which
    switched off the counter signal (the one RandomX light mode needs). A
    token without an enabled Administrators group can neither create nor
    open this namespace. If it can't be had, the window samples unlocked:
    refusing to sample is what holding the lock was for.
    """
    NAMESPACE = "MinerSentry"
    NAME = NAMESPACE + "\\PMC"
    SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

    def __init__(self) -> None:
        self._handle = None
        self.namespaced = False

    def acquire(self) -> bool:
        if not _admin_namespace():
            return True                                   # sample unlocked
        self.namespaced = True
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = wintypes.HANDLE
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.WaitForSingleObject.restype = wintypes.DWORD
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = k32.CreateMutexW(None, False, self.NAME)
        if not handle:
            return True
        state = k32.WaitForSingleObject(handle, 0)
        if state not in (0x00000000, 0x00000080):      # OBJECT_0, ABANDONED
            k32.CloseHandle(handle)
            return False                               # held by another MinerSentry
        self._handle = handle
        return True

    def release(self) -> None:
        if self._handle is None:
            return
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.ReleaseMutex.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.ReleaseMutex(self._handle)
        k32.CloseHandle(self._handle)
        self._handle = None


def thread_map(pids) -> dict[int, int]:
    """Thread id -> process id for `pids`, from ONE system-wide snapshot.

    psutil's Process.threads() walks every thread on the machine for each
    process it is asked about: 40 processes cost 1.5 CPU-seconds, more than
    the trace itself. A Toolhelp thread snapshot lists them all at once.
    """
    wanted = set(pids)
    if not IS_WINDOWS or not wanted:
        return {}
    TH32CS_SNAPTHREAD = 0x00000004
    INVALID = ctypes.c_void_p(-1).value

    class THREADENTRY32(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ThreadID", wintypes.DWORD), ("th32OwnerProcessID", wintypes.DWORD),
                    ("tpBasePri", wintypes.LONG), ("tpDeltaPri", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
    k32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if not snap or snap == INVALID:
        return {}
    out: dict[int, int] = {}
    try:
        entry = THREADENTRY32()
        entry.dwSize = ctypes.sizeof(THREADENTRY32)
        ok = k32.Thread32First(snap, ctypes.byref(entry))
        while ok:
            if entry.th32OwnerProcessID in wanted:
                out[entry.th32ThreadID] = entry.th32OwnerProcessID
            ok = k32.Thread32Next(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    return out
