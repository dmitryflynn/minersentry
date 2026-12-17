# Hardware-counter calibration (`perf` signal, issue #19)

Measured on 2026-11-29 on one machine: Intel Core i7-12700H (hybrid P/E cores,
24 MiB L3), Windows 11, virtualization-based security running. Counters read
through the ETW kernel trace (`minersentry/etwpmc.py`), elevated, in 2-second
windows. Re-run with `bench/pmu_calibrate.py`.

## What was measured

RandomX is the reference implementation, tevador/RandomX **v1.2.3**, built
locally with GCC 16 (w64devkit) and run in benchmark mode. It hashes local
nonces with a fixed seed: no pool, no wallet, no network, and nothing is mined.
The build's result matched the published reference hash. Fast mode (`--mine`)
is the 2 GiB dataset mode miners use; light mode (`--verify`) is the 256 MiB
cache mode that dodges the dataset signal. "Throttled" means the process was
suspended for 75% of every 100 ms, which is what a CPU cap does to it.

The benign set is native workloads started for the test plus whatever was
busiest on the machine at the time (browser, compositor, audio, services).

## Result

| Workload | Branches / 1k instr | L3 refs / 1k instr | L3 hit rate | L3 misses / 1k instr | Shape |
|---|---|---|---|---|---|
| **RandomX fast mode, 1 thread** | 49 | 28 | 90% | 2.7 | fast |
| **RandomX fast mode, 4 threads** | 49 | 33 | 90% | 3.3 | fast |
| **RandomX fast mode, throttled to 25%** | 50 | 30 | 76% | 7.4 | fast |
| **RandomX light mode, 1 thread** | 7 | 8 | 74% | 2.1 | light |
| random gather over 256 MiB | 174 | 124 | 28% | 89.6 | none |
| streaming sum over 256 MiB | 200 | 83 | 15% | 71.1 | none |
| matrix multiply | 88 | 1 | 66% | 0.5 | none |
| SHA-256 | 6 | 10 | 38% | 6.1 | none |
| lzma compress | 121 | 35 | 79% | 7.2 | none |
| zlib compress | 154 | 3 | 65% | 1.2 | none |
| numpy sort | 80 | 9 | 42% | 5.3 | none |
| JSON parsing in Python | 223 | 14 | 45% | 7.4 | none |
| brave.exe (4 processes) | 164–191 | 12–89 | 51–61% | 5–44 | none |
| dwm.exe | 220 | 109 | 42% | 63.6 | none |
| audiodg.exe | 162 | 65 | 29% | 46.0 | none |
| svchost.exe, PhoneExperienceHost, WUDFHost, Spotify, python, KillerNetworkService | 124–215 | 13–97 | 44–68% | 6–45 | none |

The raw counts are the fixtures in `tests/test_perfcounters.py`.

End-to-end runs through `Engine.sample_counters` scored RandomX (2 threads,
throttled to 25%) at 75, the fast-mode shape, three times out of three (78–83%
L3 hits), and every busy benign process sampled with it at 0. In the last of
those runs two benign processes, `WUDFHost.exe` and `RobloxCrashHandler.exe`,
reached 88–90% L3 hits, as high as RandomX; their branch density (193–211)
is what kept them out. Branch density does most of the separating; the L3
figures are a second condition, not an independent one.

## What changed because of it

The signal used to be L3 misses per 1,000 instructions, firing at 60
(moderate) and 150 (strong), on the idea that RandomX misses an order of
magnitude more than ordinary software. The last column shows the opposite.
RandomX misses 2–7 per 1,000 instructions: most of its memory traffic is a
2 MiB scratchpad that fits in L3 and hits. The compositor misses 64. The old
signal could never fire on RandomX and called `dwm.exe` "elevated". (Linux had
the same thresholds, so this was wrong there too.)

What does separate RandomX is two properties that come from the algorithm, not
an implementation:

- **Few branches.** It executes straight-line JIT code with a conditional
  branch every few dozen instructions: ~50 per 1,000. Everything else measured
  sits at 80–220, except SHA-256 and light mode, which are below 10.
- **Heavy L3 traffic that mostly hits.** ~30 references per 1,000
  instructions at 76–90% hits. In the calibration set benign work hit 15–79%,
  but a later run found two idle-ish services at 88–90%, so this only narrows
  what the branch density already picked out.

Throttling changes neither, because both are ratios over the instructions the
process actually ran. The hit rate does drop under throttling (90% → 76%),
because other processes evict the scratchpad between slices; the threshold
sits below that.

## Thresholds (Config)

| Shape | Branches / 1k | L3 hit rate | L3 refs / 1k | Score |
|---|---|---|---|---|
| fast | 30–70 | ≥ 70% | ≥ 15 | `perf_score_strong` (75) |
| light | ≤ 20 | ≥ 60% | ≥ 4 | `perf_score_light` (50) only beside a 256 MiB cache-sized region; otherwise named in the detail only |

Fewer than 2,000,000 instructions in the window is "no data", never clean.
The signal stays out of the weighted blend and convicts only through the
existing conviction pairs (with a 2 GiB dataset, resident miner strings, a
miner binary name, or mining arguments).

## Cost

A Windows sample is one kernel trace for every candidate at once. A full
`sample_counters` call with the default 0.5 s window, 13 candidates and a
throttled RandomX running cost 0.86 CPU-seconds (1.4 s wall), once per deep
sweep (every 45 s by default). It was 2.9 CPU-seconds before two fixes:
mapping threads to processes now takes one Toolhelp snapshot (0.06 s for 40
processes, against 1.5 s for psutil's per-process walk), and the window is
half as long. The trace itself costs more on a busier machine (15,000–55,000
context switches a second to process).

## What this does not show

- **One machine, one vendor.** AMD reports L3 through different events, and
  the `LLCReference` / `LLCMisses` sources may not exist or may mean something
  else there. Unverified.
- **The light-mode shape alone is not evidence, so alone it is not scored.**
  In this calibration SHA-256 was separated from it only by its hit rate (38%
  against 74%). In the false-positive corpus (2026-12-04, counters live)
  SHA-256 over a 16 MiB buffer ran alone, its buffer stayed in L3, and it
  matched the light-mode shape. Since 2026-12-16 it scores next to a private
  region the size of light mode's 256 MiB cache (RandomX v1.2.3 allocates
  268,439,552 bytes: 256 MiB plus a 4 KiB heap header), which plain hashing
  does not hold, and the pair is Suspicious. See the light-mode section below.
- **HPC code could share the fast-mode shape.** Branch-light numeric kernels
  with an L3-sized working set were not in the benign set. This is why the
  signal convicts only alongside something miner-specific.
- **Linux is not measured.** The same five counters are read through
  `perf_event_open` with the same scoring, but no Linux machine with PMU
  access was available, so that backend is tested against constructed data
  only.
- **Large pages.** The benchmark ran without them, as most unprivileged miners
  do. A miner with large pages makes fewer TLB walks; the branch density
  should not change, and the L3 figures were not re-measured.

## Light mode and its cache (2026-12-16)

Same machine, RandomX v1.2.3 rebuilt from source with w64devkit GCC 2.12.1;
`--verify` reproduced the published reference hash. Light mode keeps no
dataset, only its cache, and the reference implementation allocates that with
the C heap: one private region of **268,439,552 bytes** (256 MiB plus a 4 KiB
header page), with and without `--jit`, with `--secure`, and at 1 and 4
threads. `--largePages` could not run without the lock-pages privilege; it
would allocate exactly 256 MiB, which `memscan.is_rx_cache_sized` (256 MiB to
256 MiB + 2 MiB) accepts.

A survey of every process the machine had open found no private region in
255-260 MiB: 164 processes unelevated, 362 elevated (services included). That
says the size is uncommon on an ordinary desktop, not that it is rare: a
256 MiB numpy array lands in the same window (see the corpus below), so the
region never decides a verdict without the light-mode shape.

End to end through the Engine, elevated, after 30 s of light passes and one
deep sweep:

| Workload | perf | dataset | Verdict |
|---|---|---|---|
| RandomX light, 1 thread, JIT | 7 branches, 15 L3 refs per 1k, 75% hits: 50 | cache region: 50 | Suspicious 55 |
| RandomX light, 2 threads, JIT | 7 / 10 / 75%: 50 | 50 | Suspicious 55 |
| RandomX light, throttled to 25% | 7 / 14 / 75%: 50 | 50 | Suspicious 55 |
| RandomX light, interpreter | 7 / 17 / 74%: 50 | 50 | Suspicious 55 |
| SHA-256 over a 16 MiB buffer | 6 / 9 / 36%: 0 | none: 0 | Clean 30 |

The false-positive corpus run elevated the same day (counters live) stayed 0
of 10. Its two numpy workloads over 256 MiB arrays had the cache-sized region
(`dataset 50`) and stayed Clean at 32, because their shape is nowhere near
light mode's (174 and 200 branches per 1k).

It stops at Suspicious on purpose. A Monero node verifying blocks runs RandomX
in light mode and would look the same. Miner strings or mining arguments next
to the cache convict (82 and 88), as they do next to the ~2 GiB dataset.
