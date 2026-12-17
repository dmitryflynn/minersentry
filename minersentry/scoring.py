"""Pure scoring logic — no psutil, no I/O, no global state.

These functions take plain inputs and return scores, so the heart of the
product (per-signal scoring, the corroboration cap, the conviction pairs, the
verdict bands) is unit-testable in isolation. The Engine is the thin collector
that gathers inputs from psutil and calls into here.
"""

from __future__ import annotations

from dataclasses import dataclass
import ntpath
import re

from . import trust
from .config import Config


@dataclass
class Signal:
    name: str
    score: int                # 0-100
    detail: str


def name_stem(name: str) -> str:
    """Lowercased process name without a trailing .exe (the comparison key used
    for miner-name and GPU-allowlist matching)."""
    n = (name or "").lower()
    return n[:-4] if n.endswith(".exe") else n


def is_miner_name(name: str, cfg: Config) -> bool:
    """True if the process name matches a known miner.

    Check basenames and known brands with delimiter/numeric suffixes. A generic
    `miner` token is not a brand: tracker-miner-fs-3 is a desktop indexer.
    The legacy substring list is treated as brand aliases, not unbounded text.
    """
    stem = name_stem(ntpath.basename(name or ""))
    brands = cfg.known_miner_names | cfg.known_miner_substrings
    if stem in brands:
        return True
    if any(stem.startswith(k) and re.fullmatch(
               r"(?:[-_.][a-z0-9]+|\d+)(?:[-_.][a-z0-9]+)*", stem[len(k):])
           for k in brands if k):
        return True
    return False


def is_browser_content_process(argv: list[str]) -> bool:
    """True for a browser process that runs a page: a Chromium renderer, or a
    Firefox content process. Pure.

    These are told apart from the browser itself by their own command line,
    which the browser sets and a page cannot: Chromium passes
    `--type=renderer`, Firefox passes `-contentproc` and ends with `tab`.
    Electron apps match too, correctly — their renderers run web content the
    same way.
    """
    if not argv:
        return False
    if any(a == "--type=renderer" for a in argv):
        return True
    return "-contentproc" in argv and argv[-1] == "tab"


def score_cpu(recent: list[float], ncpu: int, cfg: Config) -> Signal:
    """Score sustained, steady core saturation from raw per-core CPU samples.

    `recent` is the samples within the sustained window (raw: 100 == one full
    core). We judge the most recent tail so a process's startup ramp ages out
    quickly rather than dragging the floor down; a genuinely bursty app still
    shows a low floor in that tail.
    """
    if not recent:
        return Signal("cpu", 0, "no history yet")
    tail = recent[-cfg.cpu_tail:]
    mean = sum(tail) / len(tail)
    floor = min(tail)
    detail = f"{mean/100:.1f} cores sustained (floor {floor/100:.1f})"
    if len(tail) < cfg.cpu_min_samples:
        return Signal("cpu", 0, detail + " (gathering samples)")
    if floor >= cfg.cpu_floor_full:
        return Signal("cpu", cfg.cpu_score_full, detail + " — steady at a full core or more")
    if floor >= cfg.cpu_floor_heavy and mean >= cfg.cpu_mean_heavy:
        return Signal("cpu", cfg.cpu_score_heavy, detail + " — steady heavy core load")
    if mean >= cfg.cpu_mean_flat and (mean - floor) < cfg.cpu_flat_spread:
        return Signal("cpu", cfg.cpu_score_flat, detail + " — flat sustained load")
    if mean >= cfg.cpu_mean_moderate:
        return Signal("cpu", cfg.cpu_score_moderate, detail + " — moderate sustained load")
    return Signal("cpu", 0, detail)


def score_memory(mem_scanned: bool, mem_score: int, labels: list[str],
                 error: str | None, bytes_scanned: int) -> Signal:
    """Score the memory-fingerprint result. `labels` are human descriptions of
    the hits (incl. a large-dataset note); `mem_score` is the scanner's total."""
    if not mem_scanned:
        return Signal("memory", 0, f"memory not scanned ({error or 'not scanned'})")
    if not labels:
        if error:
            return Signal("memory", 0, f"incomplete ({bytes_scanned // (1024*1024)} MiB scanned; {error})")
        return Signal("memory", 0, f"clean ({bytes_scanned // (1024*1024)} MiB scanned)")
    detail = "; ".join(labels[:5])
    if error:
        detail += f" (partial scan: {error})"
    return Signal("memory", mem_score, detail)


def score_network(hits: list[tuple[str, int, bool, bool, bool]], cfg: Config) -> Signal:
    """hits: list of (remote_ip, remote_port, is_common_legit_port, persisted,
    known_pool). Port numbers and connection duration alone are weak evidence;
    normal GPU workloads also use these ports for business services. A known
    pool IP ranks highest. A long-lived connection to a stratum-typical port gets
    a middle score, low enough that it can't convict next to CPU or GPU load but
    high enough to corroborate resident miner strings."""
    if not hits:
        return Signal("network", 0, "no pool-like connections")
    known = [h for h in hits if h[4]]
    if known:
        ip, port, _, _, _ = known[0]
        return Signal("network", cfg.net_score_known_pool,
                      f"connected to a KNOWN mining pool at {ip}:{port}")
    stratum_long = [h for h in hits if h[3] and not h[2]]
    if stratum_long:
        ip, port, _, _, _ = stratum_long[0]
        return Signal("network", cfg.net_score_stratum_persisted,
                      f"long-lived connection to {ip}:{port} (stratum-typical port)")
    ip, port, _, persisted, _ = hits[0]
    return Signal("network", min(30, cfg.net_score_weak),
                  f"connection to {ip}:{port} (port-only evidence; protocol unknown)"
                  + (" (long-lived)" if persisted else ""))


def score_gpu(recent_util: list[float], has_window: bool, allowlisted: bool,
              has_compute_ctx: bool, cfg: Config) -> Signal:
    """Score sustained GPU *compute*-engine utilization (per-process).

    Miners run headless and pin the compute engine; games/creative apps use the
    3D/video engines and own a window. So a high, steady compute floor on a
    headless, non-allowlisted process is miner-like — but headless ML/CUDA is a
    benign false-positive class, so this is never standalone hard evidence
    (corroboration promotes it, exactly like a lone CPU spike)."""
    if allowlisted:
        return Signal("gpu", 0, "allowlisted GPU application")
    if not recent_util:
        return Signal("gpu", 0, "no GPU history yet")
    tail = recent_util[-cfg.gpu_history_len:]
    mean = sum(tail) / len(tail)
    floor = min(tail)
    detail = f"{mean:.0f}% compute (floor {floor:.0f}%)"
    if len(tail) < cfg.gpu_min_samples:
        return Signal("gpu", 0, detail + " (gathering samples)")
    if floor >= cfg.gpu_floor_strong:
        score = cfg.gpu_score_strong
    elif mean >= cfg.gpu_mean_moderate:
        score = cfg.gpu_score_moderate
    else:
        return Signal("gpu", 0, detail)
    if has_compute_ctx:
        score += cfg.gpu_ctx_bonus
        detail += " + compute context"
    if has_window:
        score = int(score * cfg.gpu_window_dampen)
        detail += " (has window: dampened)"
    else:
        detail += " — headless"
    return Signal("gpu", max(0, min(100, score)), detail)


def score_name(name: str, exe: str, cfg: Config) -> Signal:
    stem = name_stem(name)
    exe_l = (exe or "").lower()
    score = 0
    bits: list[str] = []
    if is_miner_name(name, cfg) or is_miner_name(exe, cfg):
        score = max(score, cfg.name_score_known)
        bits.append("known miner process/executable name")
    if exe_l:
        for hint in cfg.suspicious_dir_hints:
            if hint in exe_l:
                score = max(score, score + 18 if score else cfg.name_score_susp_dir)
                bits.append(f"runs from {hint.strip(chr(92))}")
                break
        # Whole path components, not a string prefix: C:\Program Files2 is
        # not Program Files, and any user can create it.
        if len(stem) <= 3 and not trust.in_trusted_dir(exe, cfg.trusted_dirs):
            score = max(score, cfg.name_score_short)
            bits.append("very short name outside standard dirs")
    return Signal("name", min(100, score), ", ".join(bits) or "unremarkable name/path")


def score_probe(drop: float, cfg: Config) -> Signal:
    if drop >= cfg.probe_drop_strong:
        return Signal("probe", cfg.probe_score_strong,
                      f"CPU fell {drop:.0f}pts when a Task Manager decoy appeared")
    if drop >= cfg.probe_drop_weak:
        return Signal("probe", cfg.probe_score_weak,
                      f"CPU fell {drop:.0f}pts under monitoring decoy")
    return Signal("probe", 0, "no evasion reaction observed")


def score_dataset(large_dataset: bool, cfg: Config, rx_cache: bool = False) -> Signal:
    """A confirmed RandomX-dataset-sized committed region (~2 GiB). Not part of
    the weighted blend on its own (a database or VM can hold 2 GiB too); it
    convicts only in combination with resident miner strings (see the
    dataset+memory conviction rule), which together are diagnostic even when the
    miner is throttled below the CPU floor.

    Light mode has no dataset, only the 256 MiB cache (memscan.RX_CACHE_BYTES).
    That size is much less unusual than 2 GiB, so it scores lower
    (`rx_cache_score`, under every existing dataset pair's 60) and pairs only
    through its own rules: with miner strings or mining arguments, and with
    the light-mode counter shape for Suspicious.
    """
    if large_dataset:
        return Signal("dataset", cfg.dataset_score, "~2 GiB RandomX-sized dataset resident")
    if rx_cache:
        return Signal("dataset", cfg.rx_cache_score,
                      "256 MiB region, the size of RandomX's light-mode cache")
    return Signal("dataset", 0, "no large dataset region")


def score_perf(counts: dict | None, cfg: Config, rx_cache: bool = False) -> Signal:
    """Score a process's hardware counters against RandomX's shape (pmu.py).

    `counts` holds instructions, cycles, LLC references, LLC misses and
    branches for one sample window, from perf_event_open (Linux) or an ETW
    kernel trace (Windows, elevated). Kept out of the weighted blend: it is
    one machine's calibration, and some HPC code could share the shape. It
    convicts only alongside something miner-specific (see conviction rules).

    The light-mode shape alone is not scored, because SHA-256 over a buffer
    that fits in L3 matches it. Next to a 256 MiB region the size of
    RandomX's cache (`rx_cache`) it is: plain hashing holds no such region.
    """
    from . import pmu
    shape = pmu.classify(counts, cfg)
    if shape is None:
        return Signal("perf", 0, "no perf-counter data")
    if shape.kind == "fast":
        return Signal("perf", cfg.perf_score_strong, shape.describe())
    if shape.kind == "light":
        if rx_cache:
            return Signal("perf", cfg.perf_score_light, shape.describe()
                          + ", with a 256 MiB cache-sized region (a Monero "
                          "node verifying blocks does this too)")
        # Recognised but not scored: straight-line hashing (SHA-256 over a
        # buffer that fits in L3) has the same shape. See pmu.py.
        return Signal("perf", 0, shape.describe() + ", not scored: plain "
                      "hashing looks the same")
    return Signal("perf", 0, shape.describe())


def score_swarm(nprocs: int, cores: float, cfg: Config) -> Signal:
    """Score many processes of ONE executable sharing a large aggregate load.

    Per-process floors are easy to duck by splitting the work: twenty workers at
    a quarter core each trip nothing while mining five cores. Load is summed per
    executable instead. Like cpu/gpu this is work, not proof — build farms and
    test runners look the same — so it stays out of the weighted blend and
    convicts only next to something miner-specific.
    """
    if not cfg.swarm_enabled or nprocs < cfg.swarm_min_procs or cores < cfg.swarm_min_cores:
        return Signal("swarm", 0, "no process swarm")
    return Signal("swarm", cfg.swarm_score,
                  f"{nprocs} processes of this binary using {cores:.1f} cores together")


def score_stealth(reasons: list[tuple[str, int]], cfg: Config) -> Signal:
    """Score the signs that a process is hiding what it is.

    Concealment is not mining, so this stays out of the weighted blend and
    convicts only beside the work or a miner-specific artifact. The weights are
    deliberately uneven: miner strings sitting in unbacked executable memory
    are close to conclusive (a JIT's pages do not contain stratum protocol
    text), while a missing binary or an odd parent is corroboration.
    """
    if not cfg.stealth_enabled or not reasons:
        return Signal("stealth", 0, "nothing concealed")
    total = min(100, sum(weight for _label, weight in reasons))
    detail = "; ".join(label for label, _weight in
                       sorted(reasons, key=lambda r: -r[1])[:3])
    return Signal("stealth", total, detail)


def score_cmdline(score: int, labels: list[str], cfg: Config) -> Signal:
    """Score mining indicators found in a process's arguments.

    A miner can rename its binary and strip its strings, but it still has to be
    told where to send the money. `score` already carries the generic cap from
    `cmdline.score_of`, so generic flags (-o/-u/-t, which every CLI uses) can
    never reach the hard-evidence threshold on their own; a stratum URL, a known
    pool host, a miner-only flag or a wallet can. Kept out of the weighted blend
    like dataset/perf: it convicts through the conviction pairs, which require
    the actual work alongside it.
    """
    if not labels:
        return Signal("cmdline", 0, "no mining indicators in arguments")
    return Signal("cmdline", min(100, score), "; ".join(labels[:4]))


def score_cadence(result, available: bool, cfg: Config,
                  where: str = "") -> Signal:
    """Score a share-submission beat on one of the process's connections.

    `result` is the strongest `cadence.CadenceResult` among the process's
    tracked connections (None if none has history yet). Heartbeats and
    telemetry share this shape, so the score is small and fixed: it is clamped
    to the weakest network score, it is not in the weighted blend, and the only
    conviction rules it takes part in pair it with miner-specific evidence.
    """
    if not cfg.cadence_enabled:
        return Signal("cadence", 0, "share-cadence watch off")
    if not available:
        return Signal("cadence", 0, "share cadence not observable here")
    if result is None:
        return Signal("cadence", 0, "no tracked connection history")
    if not result.beat:
        return Signal("cadence", 0, result.describe())
    score = max(0, min(cfg.cadence_score, cfg.net_score_weak))
    return Signal("cadence", score,
                  result.describe() + (f" to {where}" if where else "")
                  + " (corroborating only: heartbeats look the same)")


def combine(signals: list[Signal], cfg: Config) -> tuple[int, str]:
    """Blend signal scores into a final (score, verdict).

    Trust dampening (for signed AV/OS binaries) is applied upstream by reducing
    the relevant Signal.score before this runs, so this stays pure and the GUI
    shows the same numbers the verdict was computed from.
    """
    by = {s.name: s.score for s in signals}

    blended = sum(w * by.get(key, 0) for key, w in cfg.weights.items())

    # Corroboration: a lone signal isn't enough unless it is standalone hard
    # evidence (strong memory / confirmed evasion). A name needs corroboration.
    present = sum(1 for s in signals if s.score >= cfg.corrob_nonzero_score)
    corroborated = present >= cfg.corrob_min_signals
    hard_evidence = (by.get("memory", 0) >= cfg.hard_memory
                     or by.get("probe", 0) >= cfg.hard_probe)

    score = int(round(blended))
    # The blend may only pass the cap with a miner-specific artifact: hard
    # memory/probe evidence or a connection to a known pool. Everything else
    # (load, port numbers, big mappings) has to go through a conviction pair.
    miner_artifact = (hard_evidence
                      or by.get("network", 0) >= cfg.net_score_known_pool
                      or by.get("cmdline", 0) >= cfg.hard_cmdline
                      or by.get("stealth", 0) >= cfg.hard_stealth)
    if (not corroborated and not hard_evidence) or not miner_artifact:
        score = min(score, cfg.suspicious_cap)

    # Conviction pairs: a behavioral signal + a corroborating one is diagnostic.
    for a, ma, b, mb, floor in cfg.conviction_rules:
        if by.get(a, 0) >= ma and by.get(b, 0) >= mb:
            score = max(score, floor)

    # Desktop profile: a known miner name, or arguments that configure mining,
    # are worth surfacing even on an idle process (a miner waiting to start).
    if cfg.profile == "desktop" and (by.get("name", 0) >= cfg.hard_name
                                     or by.get("cmdline", 0) >= cfg.hard_cmdline):
        score = max(score, cfg.desktop_name_floor)

    score = max(0, min(100, score))
    verdict = "Clean"
    for thresh, label in cfg.verdict_thresholds:
        if score >= thresh:
            verdict = label
            break
    return score, verdict
