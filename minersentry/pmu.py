"""What RandomX looks like to the CPU's performance counters (#19). Pure.

The `perf` signal used to measure last-level-cache misses per 1,000
instructions, on the idea that RandomX's random dataset reads make it miss an
order of magnitude more than ordinary software. Measured against the real
RandomX reference implementation (tevador/RandomX v1.2.3, benchmark mode, on
an Intel i7-12700H), that idea is wrong in both directions:

    RandomX fast mode            4-7 misses / 1k instr
    dwm.exe, browsers, services  20-64 misses / 1k instr

Most of RandomX's memory traffic is its 2 MiB scratchpad, which lives in L3
and hits; one dataset read per loop iteration is rare next to the arithmetic.
The old thresholds (60 / 150) never fired on a miner and marked the Windows
compositor "elevated".

What singles it out comes from the algorithm itself, so it holds for any
implementation of it, and it survives throttling because every figure is a
ratio over the instructions the process actually ran:

- **Few branches.** RandomX executes JIT-compiled straight-line code with a
  conditional branch every few dozen instructions: ~50 branches per 1,000
  instructions. Ordinary programs branch every 5-7 instructions (120-220).
- **Heavy, mostly-hitting L3 traffic.** The scratchpad is too big for L2 and
  fits in L3: ~30 LLC references per 1,000 instructions, 76-90% of them hits.
  This is the weaker of the two: most benign work hit 15-79%, but two services
  reached 88-90%. Branch density is what excluded them.

Light mode (a 256 MiB cache instead of the 2 GiB dataset, the evasion the
README lists) computes dataset items on the fly: almost no branches (~7 / 1k),
modest L3 traffic (~8 / 1k) that still mostly hits (~74%). It is recognised
and named in the detail, but it is NOT scored: SHA-256 over a 16 MiB buffer
has the same shape. In the calibration it missed far more (38% hits) because
other workloads were evicting its buffer; run alone, the buffer fits in L3 and
it matched the light-mode shape in the false-positive corpus. A shape that
benign hashing reaches whenever the cache is quiet is not evidence on its own.

Light mode does hold something plain hashing does not: its 256 MiB cache, one
private region of 268,439,552 bytes (256 MiB + a 4 KiB heap header) in the
reference implementation. Beside that region (memscan.is_rx_cache_sized) the
light shape scores `perf_score_light`, which with the cache makes a process
Suspicious. Not more: a Monero node verifying blocks runs light mode too.

Calibration (one machine, Intel hybrid; AMD's L3 events are not verified):
bench/pmu_calibration.md.
"""

from __future__ import annotations

from dataclasses import dataclass

# The counters this needs, by the names both backends report them under.
KEYS = ("instructions", "cycles", "llc_refs", "llc_misses", "branches")


@dataclass(frozen=True)
class Shape:
    kind: str                 # "fast", "light" or "" (neither)
    branches_per_ki: float
    llc_refs_per_ki: float
    llc_hit: float            # 0..1
    ipc: float
    instructions: int

    def describe(self) -> str:
        text = (f"{self.branches_per_ki:.0f} branches and {self.llc_refs_per_ki:.0f} "
                f"L3 refs per 1k instr, {self.llc_hit * 100:.0f}% L3 hits")
        if self.kind == "fast":
            return text + " — RandomX-shaped (fast mode)"
        if self.kind == "light":
            return text + " — RandomX-shaped (light mode)"
        return text


def measure(counts: dict | None, min_instructions: int) -> Shape | None:
    """The ratios, or None when too little ran to judge."""
    if not counts:
        return None
    try:
        instr = int(counts["instructions"])
        cycles = int(counts.get("cycles") or 0)
        refs = int(counts["llc_refs"])
        misses = int(counts["llc_misses"])
        branches = int(counts["branches"])
    except (KeyError, TypeError, ValueError):
        return None
    if instr < max(1, min_instructions) or min(refs, misses, branches) < 0:
        return None
    hit = 1.0 - misses / refs if refs > 0 else 0.0
    return Shape(kind="", branches_per_ki=branches * 1000.0 / instr,
                 llc_refs_per_ki=refs * 1000.0 / instr,
                 llc_hit=max(0.0, min(1.0, hit)),
                 ipc=instr / cycles if cycles > 0 else 0.0,
                 instructions=instr)


def classify(counts: dict | None, cfg) -> Shape | None:
    """Measure, then say which RandomX shape it matches, if any."""
    s = measure(counts, cfg.pmu_min_instructions)
    if s is None:
        return None
    kind = ""
    if (cfg.pmu_fast_branches_min <= s.branches_per_ki <= cfg.pmu_fast_branches_max
            and s.llc_hit >= cfg.pmu_fast_llc_hit_min
            and s.llc_refs_per_ki >= cfg.pmu_fast_llc_refs_min):
        kind = "fast"
    elif (s.branches_per_ki <= cfg.pmu_light_branches_max
          and s.llc_hit >= cfg.pmu_light_llc_hit_min
          and s.llc_refs_per_ki >= cfg.pmu_light_llc_refs_min):
        kind = "light"
    return Shape(kind, s.branches_per_ki, s.llc_refs_per_ki, s.llc_hit, s.ipc,
                 s.instructions)
