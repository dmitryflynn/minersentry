"""Behavioral detection engine — the collector.

This gathers inputs from psutil (CPU history, connections, name/path, memory
scan results, probe drops) and hands them to the pure functions in `scoring`
to produce per-signal scores and a verdict. All tunables come from `config`.
The combination is deliberate: a miner trips several signals at once, while an
ordinary heavy app trips at most one or two, so requiring corroboration is what
holds false positives down.
"""

from __future__ import annotations

import ntpath
import os
import re
import sys
import threading
import time
from collections import defaultdict, deque

import psutil

from . import cmdline as cmdline_mod
from . import containers as containers_mod
from . import procevents as procevents_mod
from . import cadence as cadence_mod
from . import etwpmc, memscan, perfcounters, poolintel, power, tcpstats, trust, winpaths
from .audit import AuditLog
from .config import Config
from .scoring import (
    Signal, combine, is_browser_content_process, is_miner_name, name_stem,
    score_cadence, score_cpu, score_dataset,
    score_cmdline, score_gpu, score_memory, score_name, score_network, score_perf,
    score_stealth,
    score_swarm,
    score_probe,
)


def _parent_name_map(procs, wanted: dict) -> dict[int, str]:
    """{pid: parent process name} for the processes that have a parent rule.

    `Process.parent()` is used rather than looking up `ppid()` ourselves,
    because it checks that the parent started BEFORE the child and returns
    None when the recorded parent PID has since been recycled. Doing the
    lookup by hand reported whatever process later took that number: on a CI
    runner that turned csrss.exe — whose parent smss.exe exits after boot —
    into a parent anomaly. A parent that cannot be identified is unknown, not
    wrong, so it is left out entirely.

    Only the few processes with a rule are looked up, so this costs a handful
    of calls per pass rather than one per process.
    """
    out: dict[int, str] = {}
    for p, _raw in procs:
        if (p.info.get("name") or "").lower() not in wanted:
            continue
        try:
            parent = p.parent()
            if parent is None:
                continue
            name = parent.name()
        except Exception:  # noqa: BLE001 - an exited parent is not evidence
            continue
        if name:
            out[p.pid] = name.lower()
    return out


def _own_code_roots() -> tuple[str, ...]:
    """Directories whose code IS MinerSentry: the package, and the harnesses
    that import it (bench, tests) when running from a checkout.

    Deliberately NOT the whole checkout root. `samples/` lives there and exists
    to imitate a miner — excluding it would blind the detector to its own test
    target, which is exactly what happened the first time this was written.
    Nor is the parent of an installed package included: that is site-packages,
    and it would excuse every tool on the machine.
    """
    package = os.path.dirname(os.path.realpath(__file__))
    roots = [os.path.normcase(package) + os.sep]
    parent = os.path.dirname(package)
    if (os.path.isfile(os.path.join(parent, "pyproject.toml"))
            and os.path.isdir(os.path.join(parent, "minersentry"))):
        for sub in ("bench", "tests"):
            path = os.path.join(parent, sub)
            if os.path.isdir(path):
                roots.append(os.path.normcase(path) + os.sep)
        entry = os.path.join(parent, "main.py")      # a second GUI instance
        if os.path.isfile(entry):
            roots.append(os.path.normcase(entry))
    return tuple(roots)


# How far past `sustained_seconds` the CPU window may reach back when passes
# are slow. Four windows: long enough for the slowest cadence measured (one
# pass per ~10s needs 40s for four samples), short enough that a process which
# stopped a couple of minutes ago is not still judged on what it did then.
CPU_WINDOW_STRETCH = 4.0


# python, python3, python3.13, pythonw, python3.13t, pypy3 ...
_PYTHON_IMAGE = re.compile(r"(?:python|pypy)(?:\d+(?:\.\d+)*t?)?w?")


def _python_script(argv: list) -> str:
    """The script file a Python command line runs, or "" for none.

    Interpreter options are skipped (and the value of `-W` / `-X` / `--check-
    hash-based-pycs`). `-c`, `-m` and `-` run no file of ours, so a cluster
    containing either of those letters means no script. Pure.
    """
    i = 1
    while i < len(argv):
        arg = argv[i] or ""
        if arg == "-" or arg == "--":
            return argv[i + 1] if arg == "--" and i + 1 < len(argv) else ""
        if arg.startswith("--"):
            i += 2 if arg == "--check-hash-based-pycs" else 1
            continue
        if arg.startswith("-"):
            flags = arg[1:]
            if flags[:1] in ("W", "X"):
                i += 1 if len(flags) > 1 else 2
                continue
            if "c" in flags or "m" in flags:
                return ""
            i += 1
            continue
        return arg
    return ""


class ProcInfo:
    __slots__ = ("pid", "name", "exe", "username", "cpu", "cpu_mean", "cpu_min",
                 "mem_mb", "threads", "signals", "verdict", "score", "mem_result",
                 "trusted", "gpu", "ctime", "container")

    def __init__(self, pid: int, cpu: float = 0.0) -> None:
        self.pid = pid
        self.name = "?"
        self.exe = ""
        self.username = ""
        self.cpu = cpu            # normalized 0-100 of whole machine (display)
        self.cpu_mean = 0.0
        self.cpu_min = 0.0
        self.gpu = 0.0            # latest GPU compute % (display)
        self.mem_mb = 0.0
        self.threads = 0
        self.signals: list[Signal] = []
        self.verdict = "Clean"
        self.score = 0
        self.mem_result: memscan.MemScanResult | None = None
        # None = not checked yet. Trust is resolved lazily (WinVerifyTrust is the
        # slowest call in a pass) and only when a score would be dampened.
        self.trusted: bool | None = False
        self.ctime: float | None = None   # process start time (PID-reuse guard)
        # The container or pod this process belongs to, when it is in one.
        # On a server "which pod" is the answer an operator can act on; a
        # host PID is gone the moment the container restarts.
        self.container = None            # containers.Container | None

    @property
    def signal_summary(self) -> str:
        return ", ".join(f"{s.name}={s.score}" for s in self.signals if s.score > 0)


class Engine:
    def __init__(self, cfg: Config | None = None, audit: AuditLog | None = None,
                 gpu_only: bool = False) -> None:
        self.cfg = cfg or Config.load()
        self.gpu_only = gpu_only
        self.gpu_scope: set[int] = set()
        self._gpu_processes: dict[int, psutil.Process] = {}
        self._ncpu = psutil.cpu_count(logical=True) or 1
        self._cpu_hist: dict[int, deque[tuple[float, float]]] = defaultdict(
            lambda: deque(maxlen=self.cfg.cpu_history_len))
        self._probe_drops: dict[int, float] = {}
        self._warm: set[int] = set()
        self._self_pid = os.getpid()
        # Only a frozen build has an exe of its own; under Python the interpreter
        # is shared with unrelated scripts, so only our own PID is excluded.
        self._self_exe = (os.path.normcase(os.path.realpath(sys.executable))
                          if getattr(sys, "frozen", False) else "")
        # Directories whose code IS MinerSentry. A second process running our
        # own code (the benchmark, the test suite, a CLI alongside the GUI)
        # necessarily holds the marker table in memory, so it reads as a miner
        # the moment it works hard — our own signatures convicting our own
        # tooling. Interpreters are not trust-dampened any more, which is right
        # for a miner written in Python but removed what used to cover this.
        self._own_code_roots = _own_code_roots()
        self._own_tooling: set[int] = set()
        # pid -> the path it was started from, kept only where that differs
        # from the file it runs now (renamed or moved while running).
        self._launch_exe: dict[int, str] = {}
        self._expected_parent = {}
        for pair in self.cfg.expected_parents:
            child, _, parent = pair.partition(":")
            if child and parent:
                self._expected_parent[child.strip().lower()] = parent.strip().lower()
        self._parent_names: dict[int, str] = {}
        self._mem_cache: dict[int, memscan.MemScanResult] = {}  # from deep scans
        # When each untrusted busy process was last read whole (deep thread):
        # pid -> (its create time, when). The create time keeps a reused PID
        # from inheriting another process's wait.
        self._read_whole_at: dict[int, tuple[float | None, float]] = {}
        # pid -> (create time, string hits of its last whole read). The
        # sampled scans between whole reads add to these, never replace them.
        self._whole_hits: dict[int, tuple[float | None, list]] = {}
        # Per-PID metadata cache (refresh the process name on every pass).
        # Recomputing exe()/username()/Authenticode every
        # pass for ~300 processes made each pass multi-second).
        self._meta: dict[int, tuple[str, str, str, bool]] = {}
        # A process's cgroup never changes, so this is resolved once per
        # PID like exe and username. Empty on Windows, which has no cgroups.
        self._container: dict[int, containers_mod.Container | None] = {}
        # Process-creation events. Deliberately NOT started here: starting
        # it spawns a helper process, and an Engine is constructed freely
        # (every test, the benchmark, each CLI run). Callers that want it
        # ask for it with start_procevents().
        self._procevents: procevents_mod.Watcher | None = None
        # Set by close(). The background refresh loops wait on it instead of
        # sleeping, so they end when the engine does rather than running for
        # the life of the interpreter.
        self._closing = threading.Event()
        self.transient: list[procevents_mod.ProcEvent] = []
        # PID -> process start time. Every per-PID cache above and below is
        # keyed by PID alone, and Windows recycles PIDs quickly; when the start
        # time changes the PID belongs to a new process and all of its cached
        # evidence (including the "trusted" flag) is dropped.
        self._ctime: dict[int, float] = {}
        self._last_verdict: dict[int, str] = {}
        # GPU snapshot (set by a background sampler, read each pass).
        self._gpu_hist: dict[int, deque[float]] = defaultdict(
            lambda: deque(maxlen=self.cfg.gpu_history_len))
        self._gpu_windows: set[int] = set()
        self._gpu_ctx: set[int] = set()
        self._gpu_misses: dict[int, int] = {}  # consecutive telemetry gaps
        # _gpu_hist/_gpu_windows/_gpu_ctx/_gpu_misses are written by a background GPU sampler
        # thread and read by the scan thread, so every access is lock-guarded.
        self._gpu_lock = threading.Lock()
        self.system_cpu_pct = 0.0  # single-owner system CPU reading (0-100)
        # Network-connection persistence: (pid, ip, port) -> first-seen ts.
        self._conn_seen: dict[tuple[int, str, int], float] = {}
        # Endpoint history that OUTLIVES a disconnect: {(pid, ip, port):
        # [first_seen, reconnects]}. Dropping it on disconnect let a miner reset
        # its own persistence clock by reconnecting.
        self._conn_hist: dict[tuple[int, str, int], list] = {}
        # Real connection ages from the OS (Windows), set by a background thread.
        self._conn_ages: dict[tuple[int, str, int], float] = {}
        # Resolved known-mining-pool IPs (populated by a background thread via
        # start_pool_intel(); empty until then, so tests do no DNS).
        self._pool_ips: set[str] = set()
        # Hidden-compute tracking.
        self._gap_streak = 0
        self._gap_ratios: list[float] = []      # calibration samples (gap / busy)
        self._gap_baseline: float | None = None  # learned normal unexplained share
        self.hidden_report = power.HiddenComputeReport()
        # Deep-scan target list, recomputed on the scan thread each pass and read
        # as a stable snapshot by the GUI's background deep thread (so that thread
        # never walks the live _cpu_hist/_meta/_conn_seen dicts concurrently).
        self._deep_targets: list[int] = []
        # PIDs holding a RandomX-dataset-sized private allocation (huge memory,
        # any CPU) — always worth a memory scan.
        self._big_mem_pids: set[int] = set()
        # Per-PID hardware-counter totals from the last deep sweep (pmu.py):
        # perf_event_open on Linux, an ETW kernel trace on Windows (elevated).
        self._perf_counts: dict[int, dict] = {}
        # Why the Windows counters are not being read, once known; reported
        # once rather than on every sweep.
        self.pmu_status = ""
        # Mining indicators from each PID's arguments. Only the matched labels
        # are kept (never the command line itself: it can hold wallets,
        # passwords and tokens). Arguments don't change for a PID's lifetime,
        # so this is resolved once per PID.
        self._cmd_hits: dict[int, list] = {}
        # Browser content processes (a tab's renderer), from their own argv.
        self._renderers: set[int] = set()
        # Per-PID (sibling count, aggregate cores) for processes sharing one
        # executable, recomputed each pass on the scan thread.
        self._swarm: dict[int, tuple[int, float]] = {}
        # Share-submission cadence. Byte-counter histories are keyed by the
        # connection 4-tuple, written by the sampler thread (start_cadence /
        # sample_cadence) and read by the scan thread, hence the lock. The
        # scan thread publishes which connections to track each pass.
        self._cadence_lock = threading.Lock()
        self._cadence_hist: dict[tuple, deque] = {}
        self._cadence_targets: set[tuple] = set()
        self._cadence_collector = None
        self._cadence_thread: threading.Thread | None = None
        self._cadence_beats: set[int] = set()   # PIDs with a beat this pass
        self.audit = audit or AuditLog()
        for p in (() if gpu_only else psutil.process_iter()):  # prime CPU baselines
            try:
                p.cpu_percent(None)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        psutil.cpu_percent(None)  # prime the system-wide baseline too, so the
        # first pass's system_cpu_pct / hidden-compute gap isn't a bogus 0
        try:
            psutil.cpu_times_percent(None)  # same, for interrupt/DPC time
        except Exception:  # noqa: BLE001
            pass

    # -- input gathering ----------------------------------------------------
    def set_gpu_scope(self, pids: set[int]) -> None:
        self.gpu_scope = {pid for pid in pids if pid > 0}
        for pid in set(self._gpu_processes) - self.gpu_scope:
            self._gpu_processes.pop(pid, None)

    def _forget_pid(self, pid: int) -> None:
        """Drop everything cached for a PID (it exited or was reused)."""
        self._cpu_hist.pop(pid, None)
        self._probe_drops.pop(pid, None)
        self._mem_cache.pop(pid, None)
        self._last_verdict.pop(pid, None)
        self._meta.pop(pid, None)
        self._perf_counts.pop(pid, None)
        self._cmd_hits.pop(pid, None)
        self._renderers.discard(pid)
        self._container.pop(pid, None)
        self._own_tooling.discard(pid)
        self._launch_exe.pop(pid, None)
        self._whole_hits.pop(pid, None)
        self._read_whole_at.pop(pid, None)
        self._warm.discard(pid)
        for key in [k for k in self._conn_seen if k[0] == pid]:
            self._conn_seen.pop(key, None)
        for key in [k for k in self._conn_hist if k[0] == pid]:
            self._conn_hist.pop(key, None)
        for key in [k for k in self._conn_ages if k[0] == pid]:
            self._conn_ages.pop(key, None)
        with self._gpu_lock:
            self._gpu_hist.pop(pid, None)
            self._gpu_misses.pop(pid, None)

    def _check_reuse(self, pid: int, ctime: float | None) -> None:
        if ctime is None:
            return
        prev = self._ctime.get(pid)
        if prev is not None and abs(prev - ctime) > 0.01:
            self._forget_pid(pid)
        self._ctime[pid] = ctime

    def _processes(self):
        attrs = ["pid", "name", "cpu_percent", "memory_info", "create_time"]
        if not self.gpu_only:
            yield from psutil.process_iter(attrs)
            return
        for pid in sorted(self.gpu_scope):
            try:
                p = self._gpu_processes.get(pid)
                if p is None or not p.is_running():
                    p = psutil.Process(pid)
                    self._gpu_processes[pid] = p
                # Reuse Process objects so cpu_percent keeps its baseline.
                p.info = p.as_dict(attrs=attrs)
                yield p
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def _pool_hits(self, pid: int, raddrs: list[tuple[str, int]],
                   now: float) -> list[tuple[str, int, bool, bool]]:
        hits = []
        for ip, port in raddrs:
            known_pool = ip in self._pool_ips
            # a known-pool IP counts on ANY port; otherwise only pool-range ports
            if port not in self.cfg.pool_ports and not known_pool:
                continue
            key = (pid, ip, port)
            self._conn_seen.setdefault(key, now)
            hist = self._conn_hist.get(key)
            if hist is None:
                # Prefer the OS's own creation time over "when we first saw it".
                hist = [self._conn_ages.get(key, now), 0]
                self._conn_hist[key] = hist
            else:
                # The ages arrive from a background PowerShell call that
                # finishes after the first pass, so a connection open at
                # startup was stamped "now" and the real age, once known, was
                # never used. Whenever the OS knows it to be older, believe it.
                os_first = self._conn_ages.get(key)
                if os_first is not None and os_first < hist[0]:
                    hist[0] = os_first
            first, reconnects = hist[0], hist[1]
            persisted = ((now - first) >= self.cfg.net_persist_seconds
                         or reconnects >= self.cfg.net_reconnects_persist)
            hits.append((ip, port, port in self.cfg.common_legit_ports,
                         persisted, known_pool))
        return hits

    def _mem_labels(self, r: memscan.MemScanResult | None) -> tuple[bool, int, list[str], str | None, int]:
        if r is None:
            return (False, 0, [], "not scanned", 0)
        labels: list[str] = []
        if r.large_page_dataset:
            labels.append("~2 GiB dataset (RandomX-sized)")
        labels += [h.label for h in r.hits]
        return (r.scanned, r.score, labels, r.error, r.bytes_scanned)

    def _cpu_stats(self, pid: int) -> list[float]:
        """The CPU samples the signal is judged on.

        Normally those inside the sustained window. But the window is in
        seconds and the samples arrive once per pass, so it silently assumes a
        pass takes about `scan_interval`. It does not while a memory sweep is
        running: measured with twelve sweep targets, passes went from every
        2.5s to every 7-10s, the 20s window never held `cpu_min_samples`, and
        a process pinned at a full core for 65 seconds read "gathering
        samples" for the whole scan.

        So when the window is short of samples only because passes are slow,
        the most recent `cpu_min_samples` are used instead, as long as they
        are not stale. How long a process has been busy must not depend on
        how quickly this program got round to looking.
        """
        now = time.time()
        cfg = self.cfg
        # .get, not [pid]: _cpu_hist is a defaultdict, and indexing it INSERTS
        # a key. This runs on the deep-scan thread too (through _holds_a_core),
        # and an insert there while the scan thread iterates the dict raises
        # "dictionary changed size during iteration". A snapshot also keeps the
        # two reads below consistent if the scan thread appends meanwhile.
        hist = list(self._cpu_hist.get(pid, ()))
        recent = [c for t, c in hist if now - t <= cfg.sustained_seconds]
        if len(recent) >= cfg.cpu_min_samples:
            return recent
        stale_after = cfg.sustained_seconds * CPU_WINDOW_STRETCH
        tail = [c for t, c in hist[-cfg.cpu_min_samples:]
                if now - t <= stale_after]
        return tail if len(tail) > len(recent) else recent

    def _build_signals(self, info: ProcInfo, raddrs: list[tuple[str, int]],
                       now: float, conns: list[tuple] | None = None) -> list[Signal]:
        cfg = self.cfg
        recent = self._cpu_stats(info.pid)
        cpu_sig = score_cpu(recent, self._ncpu, cfg)
        if recent:
            tail = recent[-cfg.cpu_tail:]
            info.cpu_mean = sum(tail) / len(tail) / self._ncpu
            info.cpu_min = min(tail) / self._ncpu

        # GPU-compute signal. Snapshot the shared GPU state under the lock.
        with self._gpu_lock:
            gpu_recent = list(self._gpu_hist.get(info.pid, ()))
            has_window = info.pid in self._gpu_windows
            has_ctx = info.pid in self._gpu_ctx
        if gpu_recent:
            info.gpu = gpu_recent[-1]
        # The allowlist goes by name, which a miner controls, so it only applies
        # to a trusted executable (a GPU miner renamed ffmpeg.exe gets no pass).
        allowlisted = (name_stem(info.name) in cfg.gpu_allowlist and bool(gpu_recent)
                       and self._trusted(info))
        gpu_sig = score_gpu(gpu_recent, has_window, allowlisted, has_ctx, cfg)

        scanned, mscore, labels, err, nbytes = self._mem_labels(info.mem_result)
        mem_sig = score_memory(scanned, mscore, labels, err, nbytes)
        name_sig = score_name(info.name, info.exe, cfg)

        # Trust dampening: a validly-signed OS/AV binary legitimately carrying
        # miner strings must not alarm, so cut its memory/name scores. Leave the
        # behavioral signals (cpu/probe) untouched. Injection hosts (svchost,
        # explorer, ...) are never dampened: they have no business holding miner
        # strings, and they are exactly where an injected miner lives.
        stem = name_stem(ntpath.basename(info.exe or info.name))
        # Neither an injection host nor an interpreter gets its evidence
        # dampened: the signed binary is the vehicle, not the thing we judge.
        injection_host = stem in cfg.injection_hosts or stem in cfg.interpreter_hosts
        # A browser content process runs a page's code, not the browser's. When
        # one is also holding a core, what is in its memory is the page's doing
        # and the browser's signature says nothing about it. Only then: an idle
        # tab showing an article about miners carries the same words, and must
        # stay as quiet as it always was.
        busy_tab = info.pid in self._renderers and cpu_sig.score > 0
        if busy_tab:
            injection_host = True
            if mem_sig.score:
                mem_sig = Signal("memory", mem_sig.score, mem_sig.detail
                                 + " (in a browser tab that is holding a core)")
        if (cfg.trusted_dampen < 1.0 and (mem_sig.score or name_sig.score)
                and not injection_host and self._trusted(info)):
            if mem_sig.score:
                mem_sig = Signal("memory", int(mem_sig.score * cfg.trusted_dampen),
                                 mem_sig.detail + " (trusted-signed: dampened)")
            if name_sig.score and not (is_miner_name(info.name, cfg) or is_miner_name(info.exe, cfg)):
                name_sig = Signal("name", int(name_sig.score * cfg.trusted_dampen),
                                  name_sig.detail + " (trusted-signed: dampened)")

        large_dataset = bool(info.mem_result and info.mem_result.large_page_dataset)
        rx_cache = bool(info.mem_result and info.mem_result.rx_cache_region)
        return [
            cpu_sig, gpu_sig, mem_sig,
            score_network(self._pool_hits(info.pid, raddrs, now), cfg),
            name_sig,
            score_probe(self._probe_drops.get(info.pid, 0.0), cfg),
            score_dataset(large_dataset, cfg, rx_cache),
            score_perf(self._perf_counts.get(info.pid), cfg, rx_cache),
            self._cmdline_signal(info.pid),
            score_swarm(*self._swarm.get(info.pid, (0, 0.0)), cfg),
            score_stealth(self._stealth_reasons(info), cfg),
            self._cadence_signal(conns or []),
        ]

    def _cadence_signal(self, conns: list[tuple]) -> Signal:
        """The share-cadence signal for one process: the first of its tracked
        connections that shows a beat, else the longest-observed one's reason."""
        col = self._cadence_collector
        available = bool(col is not None and col.available)
        if not available or not conns:
            return score_cadence(None, available, self.cfg)
        with self._cadence_lock:
            series = [(k, list(self._cadence_hist[k])) for k in conns
                      if k in self._cadence_hist]
        best = None
        best_key = None
        for key, hist in series:
            r = cadence_mod.analyse(hist, self.cfg)
            if r.beat:
                best, best_key = r, key
                break
            if best is None or r.span > best.span:
                best, best_key = r, key
        where = f"{best_key[2]}:{best_key[3]}" if best_key else ""
        return score_cadence(best, available, self.cfg, where)

    def _swarm_map(self, procs) -> dict[int, tuple[int, float]]:
        """Group this pass's processes by executable and give each member its
        group's size and aggregate load.

        Only untrusted executables are grouped: a browser legitimately runs
        dozens of renderers, and that is not evidence of anything.
        """
        if not self.cfg.swarm_enabled:
            return {}
        groups: dict[str, list[tuple[int, float]]] = {}
        for p, raw in procs:
            if p.pid == self._self_pid or raw < self.cfg.swarm_min_each:
                continue
            meta = self._meta.get(p.pid)
            exe = meta[1] if meta else ""
            if not exe or trust.in_trusted_dir(exe, self.cfg.trusted_dirs):
                continue
            groups.setdefault(os.path.normcase(exe), []).append((p.pid, raw))
        out: dict[int, tuple[int, float]] = {}
        for members in groups.values():
            if len(members) < self.cfg.swarm_min_procs:
                continue
            cores = sum(raw for _pid, raw in members) / 100.0
            for pid, _raw in members:
                out[pid] = (len(members), cores)
        return out

    def _stealth_reasons(self, info: ProcInfo) -> list[tuple[str, int]]:
        """Concealment tells for one process. Cheap: no new syscalls per pass."""
        cfg = self.cfg
        if not cfg.stealth_enabled:
            return []
        reasons: list[tuple[str, int]] = []
        # The path it was started from: a process renamed or moved while
        # running left that path empty, which is the tell.
        exe = self._launch_exe.get(info.pid, info.exe or "")
        if exe:
            lowered = exe.lower()
            if lowered.startswith("memfd:") or lowered.endswith(" (deleted)"):
                reasons.append(("image was never on disk (memfd)", cfg.stealth_memfd_image))
            elif os.path.isabs(exe) and not os.path.isfile(exe):
                # Deleted, renamed or moved while running. Windows locks a
                # running image against deletion but not against a rename, and
                # the path recorded when the process was first seen then points
                # at nothing - which is the tell either way.
                # Kernel pseudo-processes (Registry, MemCompression) report a
                # bare name rather than a path, so the isabs test excludes them.
                reasons.append(("the image it started from is gone from that path",
                                cfg.stealth_deleted_image))
        result = info.mem_result
        if result is not None and getattr(result, "injected_hits", 0):
            reasons.append(("miner strings in unbacked executable memory",
                            cfg.stealth_injected_strings))
        if info.name.startswith("[") and info.name.endswith("]") and exe:
            reasons.append(("pretending to be a kernel thread",
                            cfg.stealth_kernel_masquerade))
        parent = self._parent_anomaly(info)
        if parent:
            reasons.append((parent, cfg.stealth_parent_anomaly))
        return reasons

    def _parent_anomaly(self, info: ProcInfo) -> str:
        """Report a process whose parent is not the only one it should have.

        Only processes with exactly one legitimate parent are listed in
        `expected_parents`; a parent that has already exited is unknown, not
        wrong, so re-parenting is never treated as evidence.
        """
        expected = self._expected_parent.get(info.name.lower())
        if not expected:
            return ""
        actual = self._parent_names.get(info.pid)
        if not actual or actual == expected:
            return ""
        return f"{info.name} started by {actual}, not {expected}"

    def _cmdline_signal(self, pid: int) -> Signal:
        hits = self._cmd_hits.get(pid) or []
        return score_cmdline(cmdline_mod.score_of(hits, self.cfg.cmdline_generic_cap),
                             cmdline_mod.labels(hits), self.cfg)

    def _runs_our_code(self, argv: list, exe: str = "", cwd: str = "") -> bool:
        """True if this is a Python interpreter running a script inside
        MinerSentry's own tree.

        Verified by resolved PATH, never by a name, and only for the SCRIPT an
        interpreter runs. Accepting any argument let any process vanish from
        the scan by naming one of our files: `xmrig.exe ... <pkg>\\engine.py`
        needs no write access to anything. So `exe` (the real image, not
        argv[0], which the process controls) must be a Python interpreter, and
        the script, resolved against the TARGET's working directory rather
        than ours, must land in our tree. Without `exe` nothing qualifies.
        """
        if not exe or not _PYTHON_IMAGE.fullmatch(name_stem(ntpath.basename(exe))):
            return False
        script = _python_script(argv)
        if not script:
            return False
        if not os.path.isabs(script):
            if not cwd:
                return False
            script = os.path.join(cwd, script)
        try:
            resolved = os.path.normcase(os.path.realpath(script))
        except (OSError, ValueError):
            return False
        for root in self._own_code_roots:
            # a directory root ends in a separator; a file root is exact
            if (resolved.startswith(root) if root.endswith(os.sep)
                    else resolved == root):
                return True
        return False

    def _read_cmdline(self, proc: psutil.Process) -> list:
        """Extract (and cache) argument indicators for one process.

        Reading arguments costs ~0.1 ms, and they are fixed for a PID's
        lifetime, so this runs once per PID. Only labels are stored.
        """
        try:
            argv = proc.cmdline()
        except Exception:  # noqa: BLE001 - telemetry must never break a scan
            return []        # other-user/protected processes need admin
        # Recognising our OWN tooling is not part of the cmdline signal and
        # must not switch off with it: a second process running MinerSentry
        # holds the marker table in memory and convicts itself otherwise.
        if self._own_code_roots:
            try:
                exe = proc.exe()
            except Exception:  # noqa: BLE001 - unknown image: not ours
                exe = ""
            try:
                cwd = proc.cwd()
            except Exception:  # noqa: BLE001 - absolute scripts still work
                cwd = ""
            if self._runs_our_code(argv, exe, cwd):
                self._own_tooling.add(proc.pid)
        if is_browser_content_process(argv):
            self._renderers.add(proc.pid)
        if not self.cfg.cmdline_enabled:
            return []
        hits = cmdline_mod.indicators(argv, self.cfg)
        del argv             # don't keep the raw arguments around
        return hits

    def _trusted(self, info: ProcInfo) -> bool:
        """Resolve (and cache) the trust flag on first need."""
        if info.trusted is None:
            info.trusted = self._resolve_trust(info.pid, info.exe)
            meta = self._meta.get(info.pid)
            if meta is not None and meta[1] == info.exe:
                self._meta[info.pid] = (*meta[:3], info.trusted)
        return bool(info.trusted)

    def _resolve_trust(self, pid: int, exe: str) -> bool:
        """Whether `exe`, the file `pid` runs, earns the trust discount.

        A system folder is a path test (only an administrator can put a file
        there). A signature is a test of a FILE, so on Windows the file is
        held while it is checked and the process must still be running it
        by that path: otherwise a running miner renamed away from `exe`,
        with a signed program dropped in its place, was trusted on the
        decoy's signature.
        """
        cfg = self.cfg
        if not exe or trust.in_trusted_dir(exe, cfg.trusted_dirs) or not trust.IS_WINDOWS:
            return trust.is_trusted(exe, cfg.trusted_dirs, cfg.signature_untrusted_dirs)
        with winpaths.held_file(exe) as held:
            now = winpaths.image_path(pid)
            if not held or not now or os.path.normcase(now) != os.path.normcase(exe):
                return False
            return trust.is_trusted(exe, cfg.trusted_dirs, cfg.signature_untrusted_dirs)

    # -- deep (memory) scanning: driven async by the GUI, or sync by CLI -----
    def top_cpu_pids(self, limit: int | None = None) -> list[int]:
        limit = limit or self.cfg.deep_limit
        now = time.time()
        ranked = []
        for pid, hist in self._cpu_hist.items():
            recent = [c for t, c in hist if now - t <= self.cfg.sustained_seconds]
            if recent and pid > 4 and pid != self._self_pid:
                peak = max(recent)
                # A binary outside the system directories is scanned at a much
                # lower bar: a capped miner sits under the normal floor on
                # purpose. The check is a path test, so it costs nothing.
                meta = self._meta.get(pid)
                floor = self.cfg.deep_cpu_floor
                if meta and not trust.in_trusted_dir(meta[1], self.cfg.trusted_dirs):
                    floor = min(floor, self.cfg.deep_cpu_floor_untrusted)
                if peak >= floor:
                    ranked.append((pid, peak))
        ranked.sort(key=lambda x: x[1], reverse=True)
        return [pid for pid, _ in ranked[:limit]]

    def deep_scan_targets(self, limit: int | None = None,
                          force: set[int] | None = None) -> list[int]:
        """PIDs worth memory-scanning: the busy ones, PLUS any process holding a
        pool-port connection or carrying a miner-like name regardless of CPU,
        PLUS any explicitly forced PIDs (e.g. a --pid target).

        A heavily CPU-capped stealth miner sits below the busy floor, but it
        still has to talk to a pool — so scanning every pool-connected process
        closes that evasion (a resident-strings hit then corroborates the
        connection into a verdict).

        Shared dicts are snapshotted with list(...) so a concurrent caller never
        iterates them live; the result is capped so it can't grow without bound."""
        limit = limit or self.cfg.deep_limit
        targets = self.top_cpu_pids(limit)
        if self.gpu_only:
            targets = [pid for pid in targets if pid in self.gpu_scope]
        seen = set(targets)

        def _add(pid: int) -> None:
            if self.gpu_only and pid not in self.gpu_scope:
                return
            if pid > 4 and pid != self._self_pid and pid not in seen:
                seen.add(pid)
                targets.append(pid)

        for pid in (force or ()):                      # explicit --pid targets
            _add(pid)
        protected = len(targets)  # busy + forced targets are never truncated
        if self.gpu_only:
            for pid in sorted(self.gpu_scope):  # include idle compute contexts
                _add(pid)
        with self._gpu_lock:
            gpu_busy = [pid for pid, history in self._gpu_hist.items()
                        if history and history[-1] >= self.cfg.gpu_mean_moderate]
        for pid in gpu_busy:                          # GPU-only work, any CPU
            _add(pid)
        for pid, _ip, _port in list(self._conn_seen):  # pool-connected, any CPU
            _add(pid)
        for pid, meta in list(self._meta.items()):     # miner-like name, any CPU
            if is_miner_name(meta[0], self.cfg) or is_miner_name(meta[1], self.cfg):
                _add(pid)
        for pid in list(self._big_mem_pids):            # ~2 GiB dataset, any CPU
            _add(pid)
        for pid, hits in list(self._cmd_hits.items()):  # mining arguments, any CPU
            if cmdline_mod.score_of(hits, self.cfg.cmdline_generic_cap) >= self.cfg.hard_cmdline:
                _add(pid)
        for pid, (n, cores) in list(self._swarm.items()):   # swarm member, low CPU each
            if n >= self.cfg.swarm_min_procs and cores >= self.cfg.swarm_min_cores:
                _add(pid)
        for pid in list(self._cadence_beats):           # share-like beat, any CPU
            _add(pid)
        # Cap only the auto-discovered additions so the list can't grow without
        # bound, while always keeping the busy and explicitly-forced targets.
        capped = targets[:max(protected, max(1, limit) * 3)]
        # Scan the most suspicious first. Results land in the cache as each scan
        # finishes, so a pool-connected or miner-named process shouldn't wait
        # behind a queue of busy browsers (each takes ~1 s to scan).
        forced = set(force or ())
        pool = {pid for pid, _ip, _port in list(self._conn_seen)}
        pool |= set(self._cadence_beats)
        named = {pid for pid, meta in list(self._meta.items())
                 if is_miner_name(meta[0], self.cfg) or is_miner_name(meta[1], self.cfg)}
        named |= {pid for pid, hits in list(self._cmd_hits.items())
                  if cmdline_mod.score_of(hits, self.cfg.cmdline_generic_cap) >= self.cfg.hard_cmdline}
        big = set(self._big_mem_pids)
        gpu = set(gpu_busy)
        # busy AND running from an odd place (Temp, ProgramData, very short name)
        odd = {pid for pid, meta in list(self._meta.items())
               if score_name(meta[0], meta[1], self.cfg).score > 0}

        def rank(pid: int) -> int:
            for i, group in enumerate((forced, pool, named, big, gpu, odd)):
                if pid in group:
                    return i
            return 6
        # Within a rank, a process never memory-scanned goes first: it is the
        # one whose verdict can change. A busy browser already scanned last
        # sweep took 5 to 7 s each in front of a new miner.
        scanned = set(self._mem_cache)
        return sorted(capped, key=lambda pid: (rank(pid), pid in scanned))

    def scan_memory(self, pid: int) -> memscan.MemScanResult:
        """Memory-scan one PID and cache the result (used by the deep worker)."""
        if self.gpu_only and pid not in self.gpu_scope:
            raise ValueError(f"PID {pid} is outside the GPU-only scan scope")
        ctime = self._live_ctime(pid)
        # A browser is normally sampled, because reading all of it is slow and
        # there is nothing to suggest it is worth it. A content process that
        # has been holding a core IS worth it: sampling 37 MiB of one missed
        # every stratum string a page was holding in a real test.
        full_max = self.cfg.mem_full_scan_max_bytes
        whole = False
        if self._worth_reading_whole(pid):
            full_max = max(full_max, self.cfg.mem_busy_tab_full_scan_max_bytes)
            if pid not in self._renderers:
                self._note_read_whole(pid)
                whole = True
        budget, region_cap = memscan.budget_for(
            self._proc_private(pid), self.cfg.mem_max_bytes_per_proc,
            self.cfg.mem_max_region_read, full_max)
        r = memscan.scan_process(
            pid, budget_bytes=budget,
            max_region_read=region_cap,
            large_dataset_bytes=self.cfg.mem_large_dataset_bytes,
            full_walk=pid in self._big_mem_pids,
            region_samples=self.cfg.mem_region_samples,
            other_budget_bytes=self.cfg.mem_image_budget_bytes)
        # A whole read happens at most every mem_whole_reread_interval; the
        # sweeps between sample. A sample that misses what the whole read
        # found is not evidence it left: replacing the result made a padded
        # miner read Likely Miner at 90 s and Clean again at 102 s, and alert
        # again at its next whole read.
        if whole:
            self._whole_hits[pid] = (ctime, list(r.hits))
        else:
            kept = self._whole_hits.get(pid)
            if kept is not None and kept[0] == ctime:
                have = {h.label for h in r.hits}
                r.hits.extend(h for h in kept[1] if h.label not in have)
        # Deep scans run on a background thread and take seconds. Only keep the
        # result if the PID still belongs to the process we scanned.
        if self._same_process(pid, ctime):
            self._mem_cache[pid] = r
        return r

    def _worth_reading_whole(self, pid: int) -> bool:
        """Read this process in full up to the larger limit, not sampled?

        A busy browser tab, as before. And a busy process running from
        outside the system and program folders: a miner that committed a
        few hundred MiB of padding and wrote its strings deep inside it was
        sampled past them and scored Clean (a real test: 400 MiB of
        padding, strings 37% in). Reading 400 MiB whole took 35 to 40 s on
        the background thread, and editors and games installed under the
        user's profile match too, so such a process is read whole at most
        once per `mem_whole_reread_interval`: a miner's pool strings stay
        resident, so the first full read finds them.
        """
        if not self._holds_a_core(pid):
            return False
        if pid in self._renderers:
            return True
        meta = self._meta.get(pid)
        if not meta or trust.in_trusted_dir(meta[1], self.cfg.trusted_dirs):
            return False
        last = self._read_whole_at.get(pid)
        if last is None or not self._same_process(pid, last[0]):
            return True
        return time.time() - last[1] >= self.cfg.mem_whole_reread_interval

    def wants_whole_read(self, pid: int) -> bool:
        """Due a whole read it has not had: an untrusted process holding a
        core, not read whole since it became one (browser tabs excluded:
        they are read whole on every sweep anyway). The watcher sweeps these
        without waiting for its timer."""
        return pid not in self._renderers and self._worth_reading_whole(pid)

    def _note_read_whole(self, pid: int) -> None:
        now = time.time()
        self._read_whole_at[pid] = (self._live_ctime(pid), now)
        if len(self._read_whole_at) > 512:     # forget long-gone processes
            keep = self.cfg.mem_whole_reread_interval
            # A snapshot: the main thread pops from this dict (_forget_pid)
            # while the deep thread prunes it.
            self._read_whole_at = {p: v for p, v in list(self._read_whole_at.items())
                                   if now - v[1] < keep}

    def _holds_a_core(self, pid: int) -> bool:
        """Whether this process's CPU signal is currently non-zero."""
        try:
            return score_cpu(self._cpu_stats(pid), self._ncpu, self.cfg).score > 0
        except Exception:  # noqa: BLE001
            return False

    def _proc_private(self, pid: int) -> int:
        """Committed private bytes (Windows) or RSS (Linux), 0 if unknown."""
        try:
            mi = psutil.Process(pid).memory_info()
        except Exception:  # noqa: BLE001
            return 0
        return int(getattr(mi, "private", None) or getattr(mi, "rss", 0) or 0)

    def _live_ctime(self, pid: int) -> float | None:
        try:
            return psutil.Process(pid).create_time()
        except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
            return self._ctime.get(pid)

    def _same_process(self, pid: int, ctime: float | None) -> bool:
        if ctime is None:
            return True
        now = self._live_ctime(pid)
        return now is not None and abs(now - ctime) <= 0.01

    def sample_counters(self, pids) -> None:
        """Read the hardware counters of `pids` (pmu.py), best effort.

        Linux counts each PID on its own. Windows takes ONE kernel-trace window
        covering all of them, because the trace sees every context switch on
        the machine anyway; per PID it would cost a window each.
        """
        pids = [p for p in pids if p != self._self_pid]
        if not self.cfg.perf_enabled or not pids:
            return
        if perfcounters.available():
            for pid in pids:
                ctime = self._live_ctime(pid)
                counts = perfcounters.sample_counts(pid, self.cfg.perf_interval)
                if counts is not None and self._same_process(pid, ctime):
                    self._perf_counts[pid] = counts
            return
        if not etwpmc.IS_WINDOWS:
            return
        if not etwpmc.available():
            self._pmu_unavailable("hardware counters: not read (needs Administrator, "
                                  "and a CPU that offers them to ETW)")
            return
        ctimes = {pid: self._live_ctime(pid) for pid in pids}
        sample = etwpmc.sample(lambda: etwpmc.thread_map(pids), self.cfg.pmu_window)
        if sample.error:
            self._pmu_unavailable("hardware counters: " + sample.error)
            return
        if self.pmu_status:
            self.pmu_status = ""
            self.audit.event("hardware counters: reading again")
        for pid, counts in sample.counts.items():
            if pid in ctimes and self._same_process(pid, ctimes[pid]):
                self._perf_counts[pid] = counts

    def _pmu_unavailable(self, why: str) -> None:
        if why != self.pmu_status:
            self.pmu_status = why
            self.audit.event(why)

    def deep_probe(self, pid: int) -> memscan.MemScanResult:
        """Full deep look at one PID: memory fingerprint scan + a hardware
        counter sample. Sweeps over several PIDs use deep_sweep, which takes
        one counter window for all of them."""
        r = self.scan_memory(pid)      # raises first for a PID out of scope
        self.sample_counters([pid])
        return r

    def deep_sweep(self, pids) -> list[tuple[int, memscan.MemScanResult | None]]:
        """Deep look at every PID in `pids`: one hardware-counter sample for
        all of them, then a memory scan of each. One PID failing costs that
        PID only (its result is None)."""
        pids = list(pids)
        try:
            # --gpu-only: nothing outside the scope is read, counters included.
            self.sample_counters([p for p in pids
                                  if not self.gpu_only or p in self.gpu_scope])
        except Exception as e:  # noqa: BLE001 - counters are best effort
            self._pmu_unavailable(f"hardware counters: {type(e).__name__}: {e}")
        out: list[tuple[int, memscan.MemScanResult | None]] = []
        for pid in pids:
            try:
                out.append((pid, self.scan_memory(pid)))
            except Exception:  # noqa: BLE001
                out.append((pid, None))
        return out

    # -- one pass -----------------------------------------------------------
    def start_procevents(self) -> bool:
        """Begin recording process starts. Returns whether it is running.

        Explicit rather than automatic: it spawns a helper process, and an
        Engine is constructed freely — by every test, the benchmark, and each
        CLI run — so doing this in __init__ would start a subprocess nobody
        asked for. Safe to call twice.
        """
        if not getattr(self.cfg, "procevents_enabled", True):
            return False
        if self._procevents is not None:
            return self._procevents.available
        self._procevents = procevents_mod.Watcher(self.cfg)
        started = self._procevents.start()
        if started:
            self.audit.event("transient-process watch: "
                             f"{self._procevents.mode}")
        elif self._procevents.error:
            self.audit.event("transient-process watch unavailable: "
                             + self._procevents.error)
        return started

    @property
    def procevents_mode(self) -> str:
        return self._procevents.mode if self._procevents else "off"

    def _collect_transient(self) -> None:
        """Fold in the processes that started since the last pass.

        These are scored on their command line, path and name only: a process
        that has exited has no CPU history and nothing left to memory-scan.
        """
        watcher = self._procevents
        if watcher is None or not watcher.available:
            return
        threshold = getattr(self.cfg, "procevents_min_score", 45)
        for event in watcher.drain():
            if event.score < threshold:
                continue
            self.transient.append(event)
            self.audit.record_detection(
                pid=event.pid, name=event.name, exe=event.exe,
                score=event.score, verdict="Transient",
                signals=[("cmdline", event.score, "; ".join(event.labels[:3]))])
        # Keep the list bounded; it is a report of this session, not a log.
        if len(self.transient) > 500:
            del self.transient[:-500]

    def close(self) -> None:
        """Stop everything this engine started: the process-event helper and
        the background refresh loops.

        The loops used to be `while True` daemon threads, so every Engine that
        had started them kept a thread alive until the interpreter exited. In
        a long test run that left dozens, and one of them eventually ran a
        garbage collection that finalised a Tk object off the main thread,
        which Tcl treats as fatal: an intermittent hard crash of the suite.
        """
        self._closing.set()
        if self._cadence_collector is not None and self._cadence_thread is None:
            self._cadence_collector.close()   # no sampler thread to do it
        if self._procevents is not None:
            self._procevents.stop()
            self._procevents = None

    def scan_once(self, deep: bool = False) -> list[ProcInfo]:
        """One light pass over all processes. Cached memory results are applied
        to every process. If `deep`, synchronously memory-scan the top CPU users
        first (for headless CLI/bench use; the GUI instead calls scan_memory on
        a background thread so the live loop never blocks)."""
        now = time.time()
        procs: list[tuple[psutil.Process, float]] = []
        big_mem: set[int] = set()
        # Batch name + cpu_percent + memory_info through process_iter so each
        # process costs a single proc_info syscall this pass (reading them
        # separately multiplied it). memory_info lets us spot a RandomX-dataset-
        # sized private allocation cheaply, regardless of CPU.
        for p in self._processes():
            if p.pid == 0:
                continue
            raw = p.info.get("cpu_percent")
            if raw is None:
                continue
            self._check_reuse(p.pid, p.info.get("create_time"))
            procs.append((p, raw))
            mi = p.info.get("memory_info")
            if mi is not None and p.pid != self._self_pid:
                # Windows exposes committed private bytes; Linux has no "private"
                # field, so fall back to RSS (a RandomX dataset is resident).
                size = getattr(mi, "private", None)
                if size is None:
                    size = getattr(mi, "rss", 0)
                if size >= self.cfg.dataset_private_bytes:
                    big_mem.add(p.pid)
            if p.pid not in self._warm:  # drop the unreliable first reading
                self._warm.add(p.pid)
                continue
            self._cpu_hist[p.pid].append((now, raw))
        self._big_mem_pids = big_mem
        self._swarm = self._swarm_map(procs)
        if self._expected_parent:
            self._parent_names = _parent_name_map(procs, self._expected_parent)

        if deep:
            self.deep_sweep(self.deep_scan_targets())

        # Build the TCP connection map ONCE for the whole pass (one syscall),
        # instead of calling net_connections per process (~1500x faster).
        conn_map: dict[int, list[tuple[str, int]]] = defaultdict(list)
        # The same connections as normalised 4-tuples, for the cadence signal.
        conn4: dict[int, list[tuple]] = defaultdict(list)
        try:
            for c in psutil.net_connections(kind="tcp"):
                if self.gpu_only and c.pid not in self.gpu_scope:
                    continue
                if c.pid and c.status == psutil.CONN_ESTABLISHED and c.raddr:
                    conn_map[c.pid].append((c.raddr.ip, c.raddr.port))
                    if c.laddr:
                        conn4[c.pid].append(tcpstats.conn_key(
                            c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port))
        except (psutil.AccessDenied, OSError):
            pass
        self._set_cadence_targets(conn4)
        beats: set[int] = set()
        live_conns = {(pid, ip, port) for pid, lst in conn_map.items()
                      for ip, port in lst}

        # Single-owner system CPU reading. cpu_percent(None) keeps module-global
        # last-call state, so only the scan thread may call it (the GUI reads
        # self.system_cpu_pct instead) — otherwise two callers steal each other's
        # sampling window and both readings go erratic.
        self.system_cpu_pct = psutil.cpu_percent(None)

        # Processes that started and may already be gone. Drained here so a
        # caller gets them on the same cadence as everything else.
        self._collect_transient()

        # Hidden-compute accounting: attributed CPU + VM-host loads this pass.
        attributed_raw = sum(raw for _p, raw in procs)
        vm_loads = power.sample_vm_loads(
            {p.pid: (p.info.get("name") or "", raw) for p, raw in procs}, self.cfg)

        results: list[ProcInfo] = []
        live_pids = set()
        for p, raw in procs:
            live_pids.add(p.pid)
            if p.pid == self._self_pid:
                continue
            info = ProcInfo(p.pid, cpu=raw / self._ncpu)
            meta = self._meta.get(p.pid)
            if meta is None:
                # Resolve static fields once per PID (the slow calls: exe(),
                # username() SID lookup, Authenticode trust).
                try:
                    name = p.info.get("name") or p.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                try:
                    launched = p.exe()
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    launched = ""
                # The file it runs NOW. psutil gives the path it started
                # from, which after a rename names whatever was put there
                # later: trust and folder checks must see the real file.
                exe = winpaths.image_path(p.pid) or launched
                if launched and os.path.normcase(launched) != os.path.normcase(exe):
                    self._launch_exe[p.pid] = launched
                try:
                    username = p.username() or ""
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    username = ""
                meta = (name, exe, username, None)  # trust resolved lazily
                self._cmd_hits[p.pid] = self._read_cmdline(p)
                self._meta[p.pid] = meta
            live_name = p.info.get("name")
            if live_name and live_name != meta[0]:
                meta = (live_name, *meta[1:])
                self._meta[p.pid] = meta
            info.name, info.exe, info.username, info.trusted = meta
            info.ctime = self._ctime.get(p.pid)
            if p.pid not in self._container:
                self._container[p.pid] = containers_mod.of_pid(p.pid)
            info.container = self._container[p.pid]
            # Another instance of THIS installed binary (same file path) is us.
            # Matching by file name let any miner rename itself MinerSentry.exe
            # and vanish from the scan entirely.
            if self._self_exe and info.exe and os.path.normcase(info.exe) == self._self_exe:
                continue
            if p.pid in self._own_tooling:
                continue      # another process running MinerSentry itself

            info.mem_result = self._mem_cache.get(p.pid)
            info.signals = self._build_signals(info, conn_map.get(p.pid, []), now,
                                               conn4.get(p.pid, []))
            info.score, info.verdict = combine(info.signals, self.cfg)
            if any(s.name == "cadence" and s.score > 0 for s in info.signals):
                beats.add(p.pid)

            # Display-only fields (mem/threads) each cost a proc_info syscall, so
            # fetch them lazily only for non-idle rows the GUI actually shows.
            if info.score > 0 or info.cpu >= 2.0 or info.gpu >= 2.0:
                try:
                    with p.oneshot():
                        info.mem_mb = p.memory_info().rss / (1024 * 1024)
                        info.threads = p.num_threads()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            self._note_transition(info)
            results.append(info)

        # Hidden-compute report (system-level). Require the unaccounted gap to
        # hold for several samples before flagging, to reject sampling skew.
        if self.gpu_only:
            # The scope omits CPU-only work; it cannot explain system-wide CPU.
            self.hidden_report = power.HiddenComputeReport(
                note="GPU-only mode: system-wide hidden-compute accounting disabled")
        elif self.cfg.power_enabled:
            busy = self.system_cpu_pct * self._ncpu  # raw per-core sum
            explained = attributed_raw + self._irq_raw()
            excess = self._gap_excess(busy, max(0.0, busy - explained))
            if excess >= self.cfg.unaccounted_cores_threshold * 100.0:
                self._gap_streak += 1
            else:
                self._gap_streak = 0
            persisted_gap = self._gap_streak >= self.cfg.hidden_persist_samples
            # Hand compute_report the excess over baseline as the unexplained gap.
            self.hidden_report = power.compute_report(
                busy, busy - excess, vm_loads, persisted_gap, self.cfg)
            if self.hidden_report.flagged:
                self.audit.event("hidden-compute: " + self.hidden_report.note)

        for dead in set(self._cpu_hist) - live_pids:
            self._cpu_hist.pop(dead, None)
            self._probe_drops.pop(dead, None)
            self._mem_cache.pop(dead, None)
            self._last_verdict.pop(dead, None)
        for dead in set(self._meta) - live_pids:
            self._meta.pop(dead, None)
        for dead in set(self._ctime) - live_pids:
            self._ctime.pop(dead, None)
        for dead in set(self._perf_counts) - live_pids:
            self._perf_counts.pop(dead, None)
        for dead in set(self._cmd_hits) - live_pids:
            self._cmd_hits.pop(dead, None)
        # Without this a dead PID's container outlived it: a leak in the
        # service, and a reused PID (no longer in _ctime, so not detected as
        # reuse) was reported in a container it was never in.
        for dead in set(self._container) - live_pids:
            self._container.pop(dead, None)
        self._own_tooling &= live_pids
        self._cadence_beats = beats
        self._warm &= live_pids
        # Prune GPU history in place under the lock (reassigning the dict would
        # race the sampler thread's defaultdict insert -> "changed size" errors).
        with self._gpu_lock:
            for dead in set(self._gpu_hist) - live_pids:
                self._gpu_hist.pop(dead, None)
                self._gpu_misses.pop(dead, None)
        # Drop first-seen timestamps for connections that have CLOSED, so a
        # process that later re-opens the same ip:port starts its persistence
        # clock fresh instead of inheriting a stale (already-"persisted") entry.
        for key in set(self._conn_seen) - live_conns:
            self._conn_seen.pop(key, None)
            hist = self._conn_hist.get(key)
            if hist is not None:
                hist[1] += 1      # it dropped; the next sighting is a reconnect
        self._conn_hist = {k: v for k, v in self._conn_hist.items()
                           if k[0] in live_pids}
        # Recompute the deep-target snapshot here (on the scan thread, which owns
        # these dicts) so the GUI deep thread reads a stable list, never the live
        # dicts.
        self._deep_targets = self.deep_scan_targets()

        results.sort(key=lambda i: (i.score, i.cpu), reverse=True)
        return results

    def _irq_raw(self) -> float:
        """Interrupt + DPC (Windows) / irq + softirq (Linux) time, raw per-core.
        The OS never charges this to a process, so it is always 'unexplained'."""
        try:
            t = psutil.cpu_times_percent(None)
        except Exception:  # noqa: BLE001
            return 0.0
        pct = sum(getattr(t, f, 0.0) or 0.0 for f in ("interrupt", "dpc", "irq", "softirq"))
        return pct * self._ncpu

    def _gap_excess(self, busy: float, gap: float) -> float:
        """Unexplained CPU above this machine's normal share (raw per-core).

        Every busy machine has some CPU no process accounts for, and it grows
        with load. The first `hidden_calibration_samples` passes learn the
        normal gap/busy ratio (median, so a spike can't skew it) and never flag;
        after that the ratio adapts slowly, but only while nothing is flagged,
        so a hidden miner that appears later can't teach itself into the
        baseline. Known limit: one already running at startup is learned as
        normal (the VM/WSL check and the per-process signals still apply)."""
        cfg = self.cfg
        ratio = gap / busy if busy > 0 else 0.0
        if self._gap_baseline is None:
            self._gap_ratios.append(ratio)
            if len(self._gap_ratios) >= cfg.hidden_calibration_samples:
                vals = sorted(self._gap_ratios)
                self._gap_baseline = vals[len(vals) // 2]
            return 0.0
        excess = max(0.0, gap - self._gap_baseline * busy)
        if excess < cfg.unaccounted_cores_threshold * 100.0 and self._gap_streak == 0:
            a = cfg.hidden_baseline_alpha
            self._gap_baseline = (1 - a) * self._gap_baseline + a * ratio
        return excess

    def _note_transition(self, info: ProcInfo) -> None:
        prev = self._last_verdict.get(info.pid, "Clean")
        self._last_verdict[info.pid] = info.verdict
        rank = {"Clean": 0, "Suspicious": 1, "Likely Miner": 2}
        if rank.get(info.verdict, 0) > rank.get(prev, 0) and info.verdict != "Clean":
            self.audit.record_detection(
                pid=info.pid, name=info.name, exe=info.exe,
                score=info.score, verdict=info.verdict,
                signals=[(s.name, s.score, s.detail) for s in info.signals],
                container=info.container.label if info.container else "")

    # -- share-submission cadence ------------------------------------------
    def _set_cadence_targets(self, conn4: dict[int, list[tuple]]) -> None:
        """Publish which connections the sampler should track: every
        established connection of a scanned process (the network signal's
        own view), loopback excluded unless configured, capped."""
        cfg = self.cfg
        if not cfg.cadence_enabled or self._cadence_collector is None:
            return
        targets: set[tuple] = set()
        for pid, keys in conn4.items():
            if pid == self._self_pid or pid in self._own_tooling:
                continue
            for key in keys:
                if not cfg.cadence_include_loopback and tcpstats.is_loopback(key[2]):
                    continue
                targets.add(key)
        if len(targets) > cfg.cadence_max_connections:
            # Keep the ones with history first, so the cap never resets them.
            with self._cadence_lock:
                have = sorted(k for k in targets if k in self._cadence_hist)
            rest = sorted(targets - set(have))
            targets = set((have + rest)[:cfg.cadence_max_connections])
        self._cadence_targets = targets

    def sample_cadence(self, now: float | None = None) -> None:
        """Take one counter sample of the tracked connections (sampler thread,
        or a test calling it directly). Connections that closed are dropped."""
        col = self._cadence_collector
        if col is None or not col.available:
            return
        now = time.time() if now is None else now
        targets = set(self._cadence_targets)
        stats = col.sample(targets) if targets else {}
        horizon = now - self.cfg.cadence_history_seconds
        with self._cadence_lock:
            for key in set(self._cadence_hist) - set(stats):
                self._cadence_hist.pop(key, None)
            for key, (bytes_out, bytes_in) in stats.items():
                hist = self._cadence_hist.get(key)
                if hist is None:
                    hist = self._cadence_hist[key] = deque()
                hist.append((now, bytes_out, bytes_in))
                while hist and hist[0][0] < horizon:
                    hist.popleft()

    def start_cadence(self, collector=None, thread: bool = True) -> bool:
        """Begin sampling per-connection byte counters. Returns whether the
        collector is usable. Like start_procevents this is explicit, so a bare
        Engine (every test, the benchmark) runs no `ss` and enables no EStats.
        `collector` and `thread=False` are for tests."""
        if not self.cfg.cadence_enabled:
            return False
        if self._cadence_collector is not None:
            return self._cadence_collector.available
        col = collector if collector is not None else tcpstats.make_collector()
        self._cadence_collector = col
        if not col.available:
            self.audit.event("share-cadence watch unavailable: " + (col.error or "unknown"))
            return False
        self.audit.event(f"share-cadence watch: {col.mode}")
        if not thread:
            return True

        def _loop():
            try:
                while not self._closing.is_set():
                    try:
                        self.sample_cadence()
                    except Exception:  # noqa: BLE001 - telemetry must not crash
                        pass
                    self._closing.wait(max(1.0, self.cfg.cadence_sample_interval))
            finally:
                col.close()   # switch EStats collection back off

        self._cadence_thread = threading.Thread(target=_loop, daemon=True)
        self._cadence_thread.start()
        return True

    @property
    def cadence_mode(self) -> str:
        col = self._cadence_collector
        if col is None:
            return "off"
        return col.mode if col.available else f"unavailable: {col.error}"

    def set_probe_drops(self, drops: dict[int, float]) -> None:
        self._probe_drops = dict(drops)

    def set_pool_ips(self, ips: set[str]) -> None:
        self._pool_ips = set(ips)

    def start_connection_ages(self) -> None:
        """Keep OS connection ages fresh on a background thread (Windows).

        Without this, "long-lived" only ever means "we watched it long enough",
        so a scan shorter than net_persist_seconds could never see a pool
        connection that had already been up for hours.
        """
        if not (self.cfg.net_use_connection_age and sys.platform == "win32"):
            return

        def _loop():
            while not self._closing.is_set():
                try:
                    self._conn_ages = poolintel.sample_connection_ages(time.time())
                except Exception:  # noqa: BLE001
                    pass
                self._closing.wait(max(15.0, self.cfg.net_age_refresh_seconds))

        threading.Thread(target=_loop, daemon=True).start()

    def start_gpu_sampler(self, on_error=None) -> None:
        """Sample per-process GPU use on a background thread.

        Never inline in the scan loop. A sample costs about 0.2 s when only
        nvidia-smi is consulted, but 5-10 s on a machine with a second GPU,
        where the vendor-neutral counters have to be read as well (#18). The
        command-line scan used to sample on every pass, so on a hybrid laptop
        a 45-second scan got four passes, the GPU history never matured, and
        the benchmark's GPU miner went from Likely Miner to Clean.

        One sampler for every caller: the GUI, the watcher and the command
        line each had their own copy, two of them inline. Stops on close().
        Safe to call twice.
        """
        if getattr(self, "_gpu_thread", None) is not None:
            return
        from . import gpu as gpu_mod

        def _loop():
            while not self._closing.is_set():
                try:
                    util, windows, ctx = gpu_mod.sample()
                    self.set_gpu_util(util, windows, ctx)
                except Exception as e:  # noqa: BLE001 - telemetry, never fatal
                    if on_error is not None:
                        on_error(f"gpu sampler: {type(e).__name__}: {e}")
                self._closing.wait(max(2.0, self.cfg.gpu_sample_interval))

        self._gpu_thread = threading.Thread(target=_loop, daemon=True,
                                            name="minersentry-gpu")
        self._gpu_thread.start()

    def start_pool_intel(self) -> None:
        """Start a background thread that resolves the known mining-pool domains
        to IPs and refreshes them periodically. No-op if disabled; never started
        by tests (they'd do real DNS), so _pool_ips stays empty there."""
        if not self.cfg.pool_intel_enabled:
            return

        def _loop():
            while not self._closing.is_set():
                try:
                    self.set_pool_ips(poolintel.resolve_pool_ips())
                except Exception:  # noqa: BLE001 - DNS must never crash the app
                    pass
                self._closing.wait(max(60.0, self.cfg.pool_refresh_seconds))

        threading.Thread(target=_loop, daemon=True).start()

    def set_gpu_util(self, util: dict[int, float], window_pids: set[int] | None = None,
                     ctx_pids: set[int] | None = None) -> None:
        """Push a GPU-compute snapshot (from a background sampler). Appends each
        PID's compute % to its short history; records window/compute-context sets."""
        with self._gpu_lock:
            # Missing data is not proof of idleness, so a gap never appends a
            # zero. A PID absent for more than gpu_miss_tolerance consecutive
            # samples has its history retired; shorter gaps (a skipped pmon or
            # typeperf row) keep it, so flapping telemetry can still mature.
            for pid in set(self._gpu_hist) - set(util):
                misses = self._gpu_misses.get(pid, 0) + 1
                if misses > self.cfg.gpu_miss_tolerance:
                    self._gpu_hist.pop(pid, None)
                    self._gpu_misses.pop(pid, None)
                else:
                    self._gpu_misses[pid] = misses
            for pid, pct in util.items():
                self._gpu_hist[pid].append(pct)
                self._gpu_misses.pop(pid, None)
            if window_pids is not None:
                self._gpu_windows = set(window_pids)
            if ctx_pids is not None:
                self._gpu_ctx = set(ctx_pids)

    @property
    def ncpu(self) -> int:
        return self._ncpu
