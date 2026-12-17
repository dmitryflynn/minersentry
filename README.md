# MinerSentry

[![CI](https://github.com/dmitryflynn/minersentry/actions/workflows/ci.yml/badge.svg)](https://github.com/dmitryflynn/minersentry/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

MinerSentry finds cryptominers on **Windows 10/11 and Linux** by watching what
they do. A miner has to burn CPU or GPU time on a hashing algorithm, and that
stays true after it has been recompiled, packed, renamed or injected into
another process. Those are the tricks that tend to get past a scanner that
matches file hashes.

It can also read the CPU's hardware performance counters, which recognise
RandomX by the way it uses the processor, even when the miner is throttled. On
Windows that part needs Administrator, though you don't have to install a driver.

> This is a defensive tool. The included `samples/fake_miner.py` is a
> **harmless** test target: it acts like a miner but mines nothing and connects
> nowhere. MinerSentry reads process state and writes its own log and action
> journal. It only changes anything else when you confirm an action (suspend,
> terminate, quarantine a binary, remove an autostart entry) or install the
> background service.

![MinerSentry catching the benign test target, run under the name updater.exe: its memory holds miner strings but it stays Clean until sustained CPU corroborates them, then it becomes Likely Miner at 82](docs/demo.gif)

In the recording above, the test target runs as an unsigned `updater.exe`, so
the name gives nothing away. It has miner strings in memory, which on their own
leave it marked Clean. Once it has kept a core busy for 20 seconds, the two
together are enough. Recorded with `bench/record_demo.py` and sped up 2.5x.

Here is a RandomX miner **throttled to 1% CPU**, with no pool connection. There
is no CPU spike to notice, but its 2 GB dataset and the strings in its memory
give it away:

```text
$ minersentry-scan --duration 28 --watch target
    PID   CPU%  GPU% SCORE  VERDICT       NAME
  11288      1     0    82  Likely Miner  target.exe  (detected +14.0s)

1 likely miner(s), 0 suspicious
```

## Why watch behavior

Defender and Malwarebytes rely a lot on signatures and lists of known-bad files.
Miners get around that all the time. A fresh build has a new hash, the file gets
renamed, the code is injected into `svchost`, the pool traffic is encrypted. The
one thing a miner can't give up is the hashing itself, running nonstop on your
hardware, so that is what MinerSentry scores.

| Trick | Signature or hash scanner | MinerSentry |
|---|---|---|
| Fresh or recompiled build (new hash) | Nothing to match | Still caught, the work is the same |
| Renamed or packed binary | Often missed | Caught |
| Injected into a signed process (`svchost`) | Often missed, the process is signed | Memory scan finds it; common injection hosts get no trust discount |
| CPU capped at 1-20% | Often missed | Dataset size and hardware counters (`perf`) |
| Pauses when a monitor opens | Often missed | The evasion probe |
| Encrypted pool traffic | Can't read the payload | Port and how long the connection lasts |

One caveat: this table compares two *approaches*. Measuring MinerSentry against
Defender or Malwarebytes would take live malware in an isolated VM (see the
benchmark section), and this project never runs that on your machine.

## The signals

Every process gets several separate scores from 0 to 100, which are combined
into one verdict. A single signal is never enough for **Likely Miner**. It takes
actual work (CPU, GPU, cache behavior) plus something only a miner would have,
or two traces that only miners leave. A known miner name by itself shows up as
*Suspicious* on a desktop and stays quiet on a cloud host (see
[Profiles](#profiles-desktop-and-cloud)).

### cpu

Looks for a core that stays busy, steadily. What matters is how high the load
stays at its lowest, so short bursts don't count. It's measured per core, which
means a one-thread miner on a 20-core machine still shows up.

### gpu

Looks for a background process keeping the **GPU compute engine** busy. This
catches GPU-only miners that CPU numbers would never show.

On NVIDIA the per-process load comes from `nvidia-smi pmon`. For other vendors
it comes from the Windows "GPU Engine" performance counters (PDH). That order
came out of testing: with a real OpenCL job holding this laptop's RTX 3050 at
99%, PDH showed one non-zero instance on the whole machine (System/Copy, 0.01%)
while pmon showed the job at 98%.

Intel is stranger, and AMD uses the same driver model. Those counters have no
compute engine at all. The same job on this laptop's Iris Xe appeared at 98.7%
on the **3D engine**, which every game uses too. So MinerSentry combines both
sources, and a 3D reading only counts if the process is doing compute, meaning
it holds an NVIDIA compute context or has an OpenCL or CUDA runtime loaded.
Before this, a miner could hide just by using the integrated GPU.

Vulkan and DirectML compute are still not seen. Their runtimes are loaded by
every browser GPU process, most games and plenty of creative software, so
counting them would make ordinary graphics look like mining. Apps with a window
(games, creative tools) and a short allowlist (Blender, OBS, DaVinci, ffmpeg and
so on) have their score reduced.

### memory

Reads each process's memory (read-only) for things miners keep there:
`stratum+tcp`, `xmrig`, `RandomX`, stratum login and submit JSON, pool names,
and a roughly 2 GiB RandomX dataset. Text is matched both as 8-bit and as UTF-16,
which is how .NET miners store it. This is what finds miners injected into
`svchost`, `explorer`, `dllhost` and the other usual hosts.

### network

Checks for open TCP connections to the ports mining pools usually use. With the
bundled pool list it also spots a connection to a **known pool's IP on any
port**, including 443. The list only has the mining endpoints, never pool
websites, and anything in a shared CDN range (Cloudflare, Fastly) is thrown out
because unrelated sites share those addresses. A connection that stays open
scores higher than one that comes and goes.

### name

Known miner file names, and programs running from places they shouldn't (Temp,
ProgramData and Roaming on Windows; `/tmp`, `/dev/shm` and `/var/tmp` on Linux).

### probe

The evasion probe, which has [its own section](#the-evasion-probe).

### cmdline

Mining clues in a process's **arguments**: a `stratum://` URL, a known pool
host, a wallet address, an algorithm (`rx/0`, `kawpow`) or flags only miners use
(`--donate-level`, `--randomx-1gb-pages`). A miner can rename itself and strip
its strings, but someone still has to tell it where to send the money.

Flags that lots of programs use (`-o`, `-u`, `-t`, `--tls`) can add support to
other evidence but can't convict on their own. Only the names of what matched
are kept. Wallets, passwords and worker names are read and then thrown away, and
the command line is never saved.

### stealth

Signs that a process is hiding what it is: miner strings in **executable memory
with no file behind it**, a program file that has vanished from where it was
started, a `memfd`-backed binary, a fake kernel thread name, or the wrong parent
for a process that should only ever have one. Hiding isn't mining, so this only
convicts alongside real work or something miner-specific.

### swarm

Adds up load **per program file**. Twenty copies of one unsigned binary, each
using a quarter of a core, would all slip under a per-process limit while mining
five cores between them. Together they don't slip. Only untrusted programs are
grouped (a browser's many processes don't count), and like cpu and gpu it needs
miner-specific evidence to convict.

### autostart

Run keys, startup folders, services and scheduled tasks on Windows; cron,
systemd units and shell profiles on Linux. The other signals judge programs that
are running right now. This one finds a miner that is **installed but not
started**, which is how nearly every real cryptojacker survives a reboot.
Entries are judged like processes: arguments, miner names, where the file sits,
whether it is signed.

### cadence

Miners send a small message to their pool every so often. This samples each
connection's byte counters every 5 seconds, looking for small uploads (64 bytes
to 2 KiB) every 20-150 seconds, quiet in between, with little coming back. That
pattern survives TLS and port 443, where checking ports tells you nothing.

A chat app's keepalive or a telemetry ping looks exactly the same, though, so
this signal only **backs up other evidence**. It adds a small fixed score (never
more than the weakest network score), stays out of the weighted average, and
only convicts next to miner strings, mining arguments or concealment. More in
[Share-submission cadence](#share-submission-cadence).

### perf

Per-process **hardware counters**: branches, L3 references and L3 hits per
instruction. RandomX runs long stretches of straight-line generated code (about
50 branches per 1,000 instructions, where normal programs do 120-220) and hits
the L3 cache constantly, because its 2 MiB scratchpad lives there. Since these
are ratios, capping the CPU doesn't change them.

The numbers were checked against the RandomX reference implementation
([bench/pmu_calibration.md](bench/pmu_calibration.md)). Linux reads the counters
with `perf_event_open`, Windows with an ETW kernel trace (Administrator, no
driver). This one also only backs up other evidence.

### Hidden compute

On top of the per-process signals, a **hidden compute** banner warns about work
the process list can't account for. That could be a lasting gap between total
CPU use and the sum of all visible processes (a process hidden by a rootkit), or
heavy load inside a VM or WSL host (`vmmem`, `vmwp`) that you can't look into.

Every busy machine has some CPU time that no process gets charged for
(interrupts, short-lived processes, kernel work), and it grows with load. So the
first dozen passes learn what is normal for your machine, and the banner only
appears when something stays above that.

### Containers

On Linux, a process running in a container is traced back to it. Cloud
cryptojacking lives in containers, and a host PID is no help to anyone: it's
gone as soon as the container restarts, and it doesn't say which deployment to
roll back.

`/proc/<pid>/cgroup` gives the runtime, the container ID and, if there is one,
the Kubernetes pod UID. That's enough to find the workload with one
`docker inspect` or `kubectl get pod`. Docker, containerd, CRI-O, Podman and LXC
are recognised. A process on the host is left alone, since blaming a container
for it would send someone to roll back the wrong thing.

The CLI groups findings by container, worst first, and the log records which
container each detection was in. You get the ID but no friendly name, because
names live in the runtime's API and asking for them would mean talking to a
daemon that fails differently on every platform.

### Short-lived processes

A process that starts and exits between two scans (2.5 seconds apart) never
makes it into the table. So MinerSentry also listens for new processes and
reports these separately. There is no CPU history to measure and no memory left
to read, so they are judged on command line, path and name. The command line is
often enough: `-o stratum+tcp://pool...:3333 --donate-level 0` scores 100.

Here is what that actually catches, measured with twelve processes per row:

| How long the process lived | Caught | With a command line |
| --- | --- | --- |
| about 10 ms | 0-1 of 12 | 0 |
| 1 s | 11-12 of 12 | 9-12 |
| 3 s | 12 of 12 | 12 |

So a program that launches and quits within milliseconds is **still invisible**.
This works by having WMI poll `Win32_Process`, and a process that never exists
at the moment of a poll is never seen. What it does reliably cover is the range
from about a second up to the scan interval: a miner running in short bursts to
stay ahead of a monitor, which used to be caught only by luck.

`Win32_ProcessStartTrace` would catch the millisecond cases, but it needs
Administrator and gives no command line, so you'd get a name and a PID with
little to score. Linux has nothing like this without root (the netlink proc
connector needs it), and the watcher simply reports that it isn't available.

While it runs you'll see **one extra `powershell.exe` process**. It holds the
WMI subscription and sends one line of JSON for each new process. It stops when
MinerSentry exits, and it watches its parent so it can quit on its own if
MinerSentry crashes or is force-closed. That matters because WMI limits how many
subscriptions a user can have. Eleven leftovers from test runs once pushed this
machine into "Quota violation", and after that nothing could subscribe at all.

### What gets memory-scanned

The deep memory scan doesn't just look at the busiest processes. It also pulls
in **anything with a pool connection, a miner-like name or a private allocation
the size of a RandomX dataset (about 2 GiB), however little CPU it uses**. A
heavily throttled miner can't hide below the CPU threshold that way: the dataset
or the connection gets it scanned, and the strings found there confirm it.

### Conviction rules

Some **pairs** of signals are enough to call something a Likely Miner. Each pair
needs real behavior plus a supporting trace, so an idle process that merely
contains some strings can't set it off.

- a saturated core **+** miner strings in memory
- a saturated core **+** a connection to a known pool
- miner strings **+** a long-lived connection on a stratum port
- a saturated core **+** a known miner file name
- a **swarm** of one program **+** miner strings, mining arguments, a miner name,
  a pool connection or a reaction to the probe
- **mining arguments** (pool URL, wallet, miner-only flags) **+** any steady load,
  GPU compute, pool connection, strings or dataset. The arguments already say
  what the program is for, so little else is needed. A miner throttled to a third
  of a core is still caught.
- a process that **slows down under the evasion probe** while using CPU
- a 256 MiB region the size of RandomX's **light-mode cache** **+** miner strings
  or mining arguments, however little CPU it uses
- a **share-like beat** on a connection **+** miner strings, mining arguments or
  concealment (never load alone, because heartbeats look the same)
- a saturated **GPU** **+** miner strings, a known miner name or a pool connection

A busy GPU or CPU by itself stops at *Suspicious*. Plenty of honest machine
learning jobs run with no window and a pegged GPU.

### Share-submission cadence

A miner keeps one connection open to its pool and writes a share to it now and
then. The cadence signal watches the byte counters on every established
connection of a scanned process, looking for that rhythm. It needs around five
minutes of history before it says anything, so a 20-second `minersentry-scan`
will only ever report "gathering samples".

Where the counters come from:

| Platform | Source | What you need |
|---|---|---|
| Linux | `tcp_info` via `ss -tni` (`bytes_sent`, or `bytes_acked` before kernel 4.19) | `ss` (from iproute2). Sockets are matched to processes with psutil, which can only do that for processes you can read, so **only your own unless you're root**. Sockets in another network namespace (most containers) don't appear at all. |
| Windows | `GetPerTcpConnectionEStats`, switched on per tracked connection | **Administrator.** Without it Windows refuses to switch collection on, and reading anyway "succeeds" with garbage, so the collector reports itself unavailable. With it, collection is turned on for tracked connections and off again when MinerSentry exits, and any reading whose `EnableCollection` flag isn't 1 is dropped. IPv4 only. |

`--json` shows which one is in use as `cadence_watch` (`ss tcp_info`,
`EStats (Administrator)`, `unavailable: <reason>` or `off`), so you don't mistake
a quiet cadence signal on an unelevated Windows run for good news.

The elevated Windows path was written and tested against a mocked API and has
**not yet been run on a real elevated machine**. Running the tests elevated will
exercise it (`tests/test_tcpstats.py::test_real_estats_elevated_counts_bytes`).

What it can't do:

- **It doesn't convict.** Any app that sends a few hundred bytes on a timer will
  match. Pings under 64 bytes are ignored, but a telemetry beacon and a share
  look alike by size and timing.
- **It isn't a strict timing test.** Shares are found at random, so the gaps
  between them vary a lot. Demanding clockwork would catch heartbeats and miss
  miners. This allows for jitter and checks that the uploads are small, keep
  coming and leave the line quiet in between.
- **Proxies, DoH and tunnels.** It looks at one TCP connection at a time. A miner
  going through a local proxy, VPN or multiplexed tunnel (HTTP/2, QUIC/UDP,
  DNS-over-HTTPS) hides its beat in other traffic or leaves TCP entirely.
  Loopback connections are skipped by default (`cadence_include_loopback`).
- **Padding.** A miner that pads shares past 2 KiB, batches them or adds fake
  traffic no longer has the shape this looks for.

To turn it off, set `"cadence_enabled": false` in the admin config.

## The evasion probe

Some miners stop the moment you open Task Manager, so you never see the spike.
MinerSentry uses that against them. It starts harmless decoys named after the
tools miners watch for (`taskmgr.exe`, `procexp64.exe`, `ProcessHacker.exe`,
`SystemInformer.exe`, `perfmon.exe`, `resmon.exe`; `htop`, `top`, `nvtop`, `btop`
on Linux). Each is just a copy of `ping` or `sleep` that sits and waits. Then it
looks for busy processes whose **CPU drops to almost nothing** while the decoys
are up and comes back after. Normal software has no reason to care that a process
monitor appeared.

Two things that used to give the decoys away are fixed. Their folder no longer
has a telltale `msentry_` prefix, and each decoy now has a real off-screen window
with a matching title (`Task Manager`, `Process Explorer` and so on), because
many evasive miners look for the window. Those windows keep processing their
messages, since a window that doesn't can freeze anything that lists window
titles, including real monitors.

On some systems `sleep` is part of one big multi-purpose binary (busybox, or
coreutils built that way), and a renamed copy won't run (`unknown program
'htop'`). There the decoy keeps its real process name and carries the monitor
name in its command line. It's a partial fix, but better than decoys that never
start.

MinerSentry is still the decoys' parent, which a determined miner could check.
Starting them through the shell would hide that, but then they can only be found
again by looking up their file path, which some systems refuse, leaving decoys
you can't confirm or stop. Knowing they ran seemed more important than hiding
where they came from.

Only the first measurement looks at every process. Later ones only recheck the
ones that were busy, because going through all ~400 processes on a desktop took
longer than the decoys lived. Against the harmless evader in `samples/` it caught
4 runs out of 4 with no other flags. It hasn't been tested on real evasive
malware.

## Run it

Install it (you get the `minersentry` window, the `minersentry-scan` command line
tool and the `minersentry-service` background watcher):

```bash
pipx install git+https://github.com/dmitryflynn/minersentry
# or:  pip install git+https://github.com/dmitryflynn/minersentry
minersentry          # GUI
minersentry-scan     # headless scan
```

Or run it from a checkout:

```bash
pip install -e .
python main.py       # GUI  (same as `minersentry`)
```

You can also build a standalone `.exe` that runs without Python:

```bash
powershell -ExecutionPolicy Bypass -File build.ps1
# -> dist\MinerSentry.exe
```

Run it **as Administrator** if you want it to scan the memory of protected
processes and be able to end them.

## Try it safely

`samples/fake_miner.py` is a **harmless** test target. It mines nothing and
connects to nothing. It only acts the part: steady load on a core, miner strings
held in its own memory, and with `--evade`, slowing down when `taskmgr.exe`
shows up.

```bash
python samples/fake_miner.py --unsigned            # -> MinerSentry flags it "Likely Miner"
python samples/fake_miner.py --unsigned --evade    # -> also caught by the evasion probe
python samples/fake_miner.py --unsigned --net      # -> exercises the network signal (localhost only)
python samples/fake_miner.py --unsigned --dataset 2048   # -> real memory-hard hashing over a 2 GB
                                                         #    RAM working set: trips the RandomX-
                                                         #    dataset memory signal. RAM only,
                                                         #    freed on exit.
```

**Why `--unsigned`?** To avoid false alarms, MinerSentry goes easier on properly
signed programs. `python.exe` is signed, so a test run directly under it comes
out *Clean*, which is correct. `--unsigned` reruns the target with a copy of
Python that has its signature stripped, in a temp folder that is deleted
afterwards, so it looks like a real miner would: its own unsigned program. Leave
the flag off if you want to see the trust discount at work.

There are two test pages for in-browser mining. Both are harmless and neither
touches the network. `samples/browser_load.html` keeps one core busy in a Web
Worker and holds the kind of text a web miner keeps in memory.
`samples/browser_busy.html` keeps a core busy and holds nothing. Open each and
scan: the first tab's process is flagged **Likely Miner** within about half a
minute, and the second stays **Clean**, because a merely busy tab looks like any
heavy web app.

A tab's memory only counts against it while that tab is holding a core. The
browser is signed, but a tab runs the page's code, so the signature says nothing
about what's inside. An idle tab showing an article about miners has the same
words in it, and is left alone.

To watch it all happen: open MinerSentry, start the target, wait about 20 seconds
for it to collect CPU history, then click **Deep scan (memory)** and **Run
evasion probe**. With `--unsigned` the target shows up as `msentry_target.exe`.

## Controls

- **Pause/Resume monitoring** stops or starts the live scan (every ~2.5 s).
- **Deep scan (memory)** checks the candidates' memory right now. It also runs on
  its own every 45 s (`deep_auto_interval`) while monitoring is on.
- **Run evasion probe** runs the decoy test.
- **Scan autostart** reads Run keys, tasks, services, cron and systemd and lists
  anything that looks like a miner, along with where to find it.
- **Suspend selected** freezes a process instead of killing it, so it stops
  earning but you can still inspect it. It offers to resume right away.
- **Terminate selected** ends the process after asking you. It refuses if that
  PID now belongs to a different process than the one on screen.
- **Quarantine binary** moves the program file somewhere it can't be launched and
  remembers where it came from.
- **Block its address** adds a firewall rule against an address the process is
  connected to. The miner keeps running but its submissions fail. Loopback,
  link-local and multicast addresses are never offered. LAN addresses are, since
  miners often use a local proxy. Needs Administrator.
- **Undo an action** lists everything that can be put back, newest first:
  removed autostart entries, quarantined files and firewall blocks.
- **Background watcher** shows whether the watcher is installed and running, and
  lets you install, update or remove it. See
  [Background monitoring](#background-monitoring).

Scan controls are on the top row. Actions for the selected process are on the row
below.

## Headless scan and benchmark

You can run the engine without a window, for scripts, CI or a quick look:

```bash
python -m minersentry.cli --duration 25            # table of non-idle processes + verdicts
python -m minersentry.cli --duration 25 --json     # machine-readable summary
minersentry-scan --check-update                    # newer release, or advisories for this version?
```

Check autostart locations, with or without scanning processes:

```bash
minersentry-scan --autostart-only          # just the autostart check
minersentry-scan --autostart-only --json
minersentry-scan --duration 30 --autostart # processes and autostart together
```

On the desktop this was built on, that reads 1,138 entries in about 4.5 seconds
and reports none of them. The bar is set high on purpose, because a long list of
maybes is a list nobody reads. A Run key pointing at a miner with a pool URL and
a wallet scores 100.

What it reads:

| Windows | Linux |
| --- | --- |
| Run / RunOnce keys (HKCU, HKLM, Wow6432Node) | `/etc/crontab`, `/etc/cron.d`, per-user crontabs |
| Startup folders, including `.lnk` targets | systemd `.service` **and `.timer`** units |
| Services and kernel drivers, including `Parameters\ServiceDll` | `~/.config/autostart`, `/etc/xdg/autostart` |
| Scheduled tasks from `schtasks` **and from task XML on disk** (hidden tasks) | `/etc/ld.so.preload` |
| IFEO debuggers, AppInit_DLLs, Winlogon Shell/Userinit | `authorized_keys` forced commands |
| WMI event subscriptions, BITS jobs | shell profiles, `/etc/profile.d`, `/etc/init.d`, `rc.local` |
| netsh helper DLLs, AppCertDlls, LSA packages | PAM modules loaded from off-path |
| Active Setup `StubPath`, print monitors | udev rules with `RUN+=` / `PROGRAM=` |
| Group Policy startup/logon scripts, Office add-ins | |
| Accessibility binaries replaced by a shell (`sethc.exe`) | |

Windows accepts four ways of writing a service's `ImagePath` (relative,
`\SystemRoot\`, `%SystemRoot%` and the `\??\` device prefix), and all four are
handled. A path that doesn't resolve to a file leaves nothing to check for a
signature or location, and handling only one of those forms left 490 of 793
service entries on the development desktop unchecked. A kernel driver registered
from outside `System32\drivers` and the DriverStore counts against it: of 461
driver services here, 460 are in those two places, and the odd one out is signed.

There's no list of known-good DLLs. Every machine has a dozen legitimate netsh
helpers and print monitors, and keeping their names current is a losing game.
Instead, a signed file under System32 only gets the "unusual location" weight
(35), which is below the reporting line (45), so it stays quiet. An unsigned DLL,
or one in a drop folder, goes over.

The accessibility check is different. Windows system files are signed through
catalogs, so checking the file's own signature fails even for the real thing.
MinerSentry compares file hashes, which gives a clear answer: either the file in
System32 *is* `cmd.exe` or it isn't.

Some findings can't safely be removed for you, and MinerSentry says why. An LSA
package is one entry in a `REG_MULTI_SZ` list, and deleting the whole value stops
Windows booting. The spooler rewrites a print monitor if you delete it in the
wrong order. A Group Policy script comes back from the domain at the next
refresh. A broken PAM file locks out every account, root included. For those you
get instructions instead.

To rerun the evasion benchmark, which puts each **harmless** behavior profile
from `samples/fake_miner.py` through the engine and records the verdict and how
long it took:

```bash
python bench/run_bench.py          # writes bench/results.md and results.csv
```

These are stand-ins that behave like miners, so a signature scanner is right not
to flag them. The table shows what MinerSentry catches from behavior, including
where it starts to miss heavily CPU-capped miners. It isn't a head-to-head with
antivirus. That would need live malware in an isolated VM, which the harness
never runs.

## Linux and NVIDIA GPUs

On Linux the GPU signal comes from `nvidia-smi pmon` (SM activity per process).
You need the NVIDIA driver and `nvidia-smi` on your PATH. No CUDA toolkit or
PyTorch.

```bash
minersentry-scan --duration 60 --gpu --json
```

Some things worth knowing:

- Only compute-only (`C`) rows count. Graphics and mixed rows are ignored, and a
  process using two GPUs gets the busier one's number, without adding them.
- SM activity isn't the same measure as the Windows compute counter, so you may
  need to adjust thresholds for your hardware.
- A headless Linux box has no windows, so the "has a window" discount that
  protects games on Windows doesn't apply.
- A `-` from pmon means "unknown", never zero. If a process disappears from the
  readings for more than `gpu_miss_tolerance` samples (default 2), its GPU
  history is thrown away so nothing stale lingers.
- A process busy on the GPU gets memory-scanned even if its CPU is idle.

A normal training job pins both CPU and GPU, so that pair alone never convicts.
It needs a miner name, miner strings or a pool connection too.

So far this has been checked on Linux with full GPU passthrough on NVIDIA. AMD
and Intel GPUs are read from DRM fdinfo (`/proc/<pid>/fdinfo`), where the kernel
reports engine time per client. That code follows the kernel's documented format
and its math is tested, but it hasn't run on real AMD or Intel hardware on Linux.
MIG hasn't been tested either. Reports are welcome.

### GPU-only scan

```bash
minersentry-scan --duration 45 --gpu-only --json
```

`--gpu-only` looks only at processes holding an NVIDIA compute context, idle ones
included, and skips everything else (CPU-only work, plain graphics). `--pid`
can't widen it. The hidden compute check is off here, since the process list is
incomplete on purpose.

It needs a working `nvidia-smi` on Windows or Linux. If the very first query
fails, the scan exits with an error, because an empty list from a broken driver
would look just like a clean machine. A later hiccup (one timeout halfway
through) keeps the last good list and prints a warning. This mode can't see CPU
miners, or miners that drop their compute context.

## Profiles: desktop and cloud

The two kinds of user disagree on one thing: a process *named* like a miner that
isn't doing anything.

| | `desktop` (default) | `cloud` |
|---|---|---|
| idle `xmrig.exe` | Suspicious | Clean |
| `xmrig` + sustained CPU or GPU | Likely Miner | Likely Miner |
| strings, dataset or pool evidence | unchanged | unchanged |

On your own PC an idle xmrig is worth a look, since it may be paused or waiting
for you to close Task Manager. On a shared GPU host people run oddly named jobs
all day, and every alert costs someone time. Choose with `--profile cloud` or
`"profile": "cloud"` in the admin `config.json`. The per-user file can't set it,
because `cloud` is the more relaxed of the two (see
[Configuration](#configuration)).

Name matching works the same in both. It knows the common brands and their usual
variants (`xmrig-notls`, `gminer64`, `nbminer_v42`) and checks the program file's
name too, so renaming the visible process doesn't help. The bare word "miner"
doesn't match: `tracker-miner-fs-3`, `miner-cuda12`, `notxmrig` and
`xmrighelper` are all left alone. If your `config.json` overrides
`known_miner_names`, remove any generic `miner` entry. A valid signature doesn't
excuse a known miner name either, as plenty of miners ship signed.

Weak memory hints (a 2 GiB mapping, algorithm names like `randomx`, crypto
constants) can only count for so much, however many turn up, because machine
learning software has all of them. Protocol text like `stratum+tcp` and
`"method":"submit"` is what carries real weight.

Thanks to [@cocoLC](https://github.com/cocoLC) for the Linux GPU collector,
GPU-only mode and the cloud tuning.

## False positives

A miner detector is no use if it keeps flagging the heavy software people really
run. `bench/fp_corpus.py` runs real, harmless workloads picked because they
**look like mining** (every core busy, and in the worst case real cryptographic
hashing with crypto constants in memory) and checks that none gets flagged:

```bash
python bench/fp_corpus.py        # -> bench/fp_results.md
```

| Harmless workload | Verdict | Signals that fired |
|---|---|---|
| 7-Zip LZMA benchmark (pins every core) | **Clean** | cpu 92 |
| Python SHA-256 hashing (unsigned; CPU + crypto constants) | **Clean** | cpu 92, memory (weak) |
| Python CPU compute (steady full core) | **Clean** | cpu 92 |
| node CPU compute | **Clean** | cpu 92 |

**No false positives.** Busy CPU, even with crypto constants around, stops at
*Suspicious*. A conviction needs behavior **and** something specific to mining
(stratum or XMRig strings in memory, a known pool connection, a ~2 GiB RandomX
dataset, a miner name or a reaction to the probe), and normal software has none
of those.

## Background monitoring

Without the background watcher, MinerSentry only watches while its window is
open, and only sees what your account can see. On one desktop, 170 of 352
processes wouldn't give up their memory *or* arguments to an unelevated scan, so
those could only be judged by their CPU use.

```bash
minersentry-service --run          # watch in this terminal
minersentry-service --install      # start at boot as SYSTEM/root (needs admin)
minersentry-service --status
minersentry-service --uninstall
```

The easiest way is the **Background watcher** button in the window. It shows
whether the watcher is installed and running, and installs, updates or removes it
with one UAC prompt.

With the packaged program, put the same commands after `--service`. Install and
uninstall ask for Administrator through UAC, and the result shows up in a message
box:

```powershell
MinerSentry.exe --service --install
MinerSentry.exe --service --status
MinerSentry.exe --service --uninstall
```

Installing creates a scheduled task that runs as SYSTEM on Windows (and starts
it), or a systemd unit running as root on Linux. You get two things from that.
The watcher can see processes you couldn't, and a miner running as your user
can't kill it or change the task. A watchdog running at your own level, which the
miner could just kill, would be for show.

On Windows the task's permissions let your account see whether the watcher is
running and nothing more. Run as you, `schtasks /end` reports success and
changes nothing, and `/run` is refused. If the watcher stops anyway, because an
administrator ended it or it exited, the task repeats every minute and starts it
again. Ending the packaged program used to leave half of it running with nothing
tracking it, so the next start made a second watcher, and every stop left about
30 MB in the SYSTEM temp folder. A new watcher now stops any leftover copy and
clears those folders.

None of this helps if a miner can swap out the program the service runs. So when
you install, the packaged `MinerSentry.exe` copies itself into
`%ProgramFiles%\MinerSentry\` and registers that copy, wherever you launched it
from. A source install is refused if Python or the `minersentry` package is
somewhere ordinary users can write (inside your profile on Windows, or anywhere
not owned by root on Linux). Install them system-wide first.

The task runs on battery, is never stopped for running too long, and restarts a
minute after a crash. Before 1.0.4 it was created with Windows' default settings,
which do none of that: on a laptop it often never started, and on any machine it
stopped on the third day. The window flags an install like that and *Reinstall*
fixes it. Installing again also updates the watcher to your current version.
Uninstalling stops it and deletes the copy in Program Files, but keeps the
`state` folder next to it, which holds anything an elevated MinerSentry
quarantined.

When you run it from a terminal (`--run`) there's a tray icon (Windows, built on
`Shell_NotifyIcon`, no extra dependency) to open the detection log, scan
autostart or stop watching. `--no-tray` hides it. The installed watcher has no
icon, because it runs in session 0, which can't reach your desktop.

New detections pop up a notification and are always written to the detection log.
The installed watcher shows each one as a message on every signed-in user's
desktop, because a toast sent from session 0 is accepted and then shown to
nobody. From a terminal it uses a tray balloon, then a Windows toast, then `msg`;
on Linux, `notify-send` or `wall`. The installed watcher's log is at
`C:\Windows\System32\config\systemprofile\AppData\Local\MinerSentry\detections.log`,
readable by administrators.

The watcher also rechecks autostart locations from time to time, and tells you if
its own autostart entry is deleted while it's running. `notify_min_verdict` sets
how serious a finding has to be to notify you (`Likely Miner` by default, or
`Suspicious`), and `notify_command` runs a command of your own with the title and
body.

## Update check

A few seconds after the window opens, and once a day after that, it asks GitHub's
public API whether there's a newer release and whether a published security
advisory covers your version. If so, a banner tells you. *Details* lists the
advisories and opens the download page. In an elevated window it copies the link
instead, so your browser doesn't end up running as Administrator.

It only reads. Nothing is downloaded or installed. Links are built from the
repository name and a checked version number, never taken from the response, and
a redirect away from `api.github.com` is refused. The request sends your IP
address (as any connection does) and `MinerSentry/<version>` as its User-Agent,
and that's all. The background watcher never checks.

`"update_check": false` in either config file turns it off. The per-user file can
turn it off, but can't turn it back on if the admin file says no.
`minersentry-scan --check-update` checks on demand: exit code 0 means you're up
to date, 1 means the check failed, and 2 means there's a newer release or an
advisory.

## Responding to a detection

Killing a miner right away throws out the evidence, and whatever autostart entry
launched it will just bring it back. The other options can all be undone, all ask
first, and are all recorded in `actions.jsonl`, so undoing never depends on your
memory:

| Action | What it does | Undo |
|---|---|---|
| Suspend | Freezes the process. It stops earning and you can still inspect it | Resume (the window offers it after suspending) |
| Remove autostart | Deletes the registry value, task or startup file that revives it | **Undo an action** in the window, or `minersentry-scan --autostart-undo` |
| Quarantine | Moves the file where it can't launch, remembering where it was | **Undo an action**, or `minersentry-scan --restore FILE` |
| Block address | Firewall rule dropping outbound traffic to one address (`netsh` on Windows; `iptables`, or `ip6tables` for IPv6, on Linux) | **Undo an action**, or `minersentry-scan --unblock IP` |
| Terminate | Ends the process | None |

The same things from the command line:

```bash
minersentry-scan --block 203.0.113.7       # needs Administrator / root
minersentry-scan --blocked                 # what this tool has blocked
minersentry-scan --unblock 203.0.113.7
minersentry-scan --quarantined             # what is held, and where it came from
minersentry-scan --restore xmrig.exe       # by file name, original path, or stored path
```

Each accepts `--json`. If `--restore` matches more than one file, nothing is
restored and you get the list. The list of blocks comes from the journal, so a
firewall rule you deleted by hand still appears until you unblock it here.

The journal lives in your profile, so anything running as you can write to it.
For an undo with your normal rights that's harmless, since a fake record can't do
anything its author couldn't already do. An undo run as Administrator is another
matter. So an elevated MinerSentry keeps its own journal and quarantine in
`%ProgramFiles%\MinerSentry\state` (`/var/lib/minersentry` on Linux), which only
Administrators and SYSTEM can write, and it replays nothing else. A copy of each
record still goes to your journal so a normal window can show it, but it's never
read back with elevated rights. This means an elevated window can only undo what
an elevated session did.

Restoring a quarantined file copies it back, so it picks up the permissions of
the folder it lands in. The restore is refused if the file no longer matches the
hash taken at quarantine, or if the folder now points somewhere else (a junction
into System32, for example).

Autostart removals are also tested for real. A unit test that fakes
`subprocess.run` or `winreg` shows that the right command was *built*, but it
can't catch a perfectly formed command aimed at the wrong thing, and both of the
destructive bugs found in review turned out to be exactly that. So
`bench/live_removal.py` plants a real entry of each kind, runs the real removal,
checks it's gone from the source Windows or Linux actually uses, runs the real
undo, checks it came back unchanged, and cleans up. `bench/live_removal.md` says
what that covers and what it doesn't: services need Administrator, and the
system-wide DLL load points (AppCertDlls, LSA packages, netsh helpers, print
monitors) are never planted on a working machine.

Suspending your own processes needs no special rights. Moving a file out of a
system folder, or adding a firewall rule, needs Administrator, and the action
tells you that instead of failing mysteriously.

## Weakened defences

Miners often disable protections before settling in. So the autostart scan (the
**Scan autostart** button, `--autostart` and `--autostart-only`) also reports:

- antivirus **exclusions** covering a folder, weighted much higher if
  MinerSentry has already flagged something inside it
- real-time protection turned off by policy
- `hosts` entries that send antivirus or update domains nowhere

If reading the exclusion list needs Administrator, it says so. It won't claim
there are none.

The same check lists running **kernel drivers that are known to be abused**.
XMRig loads the signed WinRing0 driver to write the processor settings (MSRs)
that make RandomX faster, and some miner campaigns bring other signed but
vulnerable drivers to switch antivirus off from inside the kernel. This is the one
place the tool relies on a list of names, so it has the weaknesses of one: it
only knows the drivers on the list, and renaming the file gets past it. Every
driver on it also has an innocent use (RTCore64 *is* MSI Afterburner), so one
sitting where its installer put it is only a minor note with no banner. The same
driver loaded from a temp or user folder is a real finding, since no installer
puts a driver there.

Both scans run in one pass so they can compare notes: the paths from autostart
findings are passed to the defence check, and an exclusion covering one of them is
reported with it. Anything serious puts a banner at the top of the window as well
as an entry in the event log.

## Pool lookups in the DNS cache

The same pass reads your operating system's DNS cache. A private proxy defeats a
list of pool IPs, and a pool on port 443 leaves only the command line to go on.
But a miner has to look up its pool *before* it can connect.
`Get-DnsClientCache` on Windows and `resolvectl show-cache` on Linux both work
without special rights.

It has two real limits:

- **The cache doesn't record which process asked.** A hit can't convict anything.
  It tells you a pool domain was looked up on this machine, and the connection
  list is the next place to check. That's why it's reported for the machine as a
  whole, like the defence checks.
- **DNS-over-HTTPS skips the system resolver.** A miner using DoH, or a web page
  in a browser with DoH on, leaves nothing here.

MinerSentry looks up every known pool domain itself to get their IPs, and those
lookups end up in this same cache, so reporting them would mean the tool citing
itself. Skipping the exact names isn't enough, because looking up
`pool.supportxmr.com` also caches its alias target `pool-phx.supportxmr.com`,
which isn't on any list. So every known pool's whole domain is ignored, whatever
the configuration says.

Nothing useful is lost. A miner using a *listed* pool is already caught by the
network signal, with a higher score. What the cache adds is a pool-looking
hostname on a domain the bundled list has never heard of.

## Configuration

There are two config files, and one has much more authority than the other:

| File | Who can write it | What it may change |
|---|---|---|
| `%ProgramFiles%\MinerSentry\config.json` (`/etc/minersentry/config.json`) | Administrator / root only | Everything |
| `%LOCALAPPDATA%\MinerSentry\config.json` (`~/MinerSentry/config.json`) | You, and so anything running as you | Scan timing within limits (never slower than the admin file sets), **adding** miner names and pool ports, turning the update check off |

Anything running as you can write the per-user file, malware included. A single
line there used to be able to switch detection off, by raising the verdict
thresholds or adding `"trusted_dirs": ["C:\\"]` to trust the whole disk. So that
file can't loosen detection anymore. Anything in it that tries is ignored and
reported in the event log (`config_warnings` in `--json`).

Scan timing is the one deliberate exception, for people on laptops who want to
scan less often. The allowed ranges are `scan_interval` 1-10 s,
`gpu_sample_interval` 2-60 s and `deep_auto_interval` 15-120 s, which keeps even
a slowed scan quick enough to notice a miner. If the admin file sets one of these,
the per-user file can't go slower than it.

Serious tuning goes in the admin file. It's only trusted when it is actually
protected: inside Program Files on Windows, or root-owned and not writable by
group or others on Linux. `--config FILE` loads a single file and trusts it
completely, for testing.

Every value is checked for type, range and shape. A bad entry is skipped with a
warning. It used to crash the scan partway, leaving the command line tool dead and
the window stuck on "Scan error".

## Limitations

- GPU compute through Vulkan or DirectML isn't seen. OpenCL and CUDA are, on
  NVIDIA, Intel and AMD. The Vulkan and DirectML runtimes are loaded by every
  browser GPU process, most games and lots of creative software, so counting them
  would turn normal graphics into "compute". On an NVIDIA GPU without
  `nvidia-smi` on PATH the GPU signal is blind, because the generic counters show
  nothing for NVIDIA compute.
- A mining browser tab is only caught while it acts like one: its process has to
  be holding a core, and the page has to keep recognisable protocol text in
  memory. A web miner that throttles hard or obfuscates its strings won't be
  seen. Your browser's own Task Manager (Shift+Esc in Chromium) tells you which
  tab a flagged process is. MinerSentry can't, since the process's command line
  doesn't include the URL. Browser extensions aren't inspected at all.
- Autostart scanning reads what your user can read. Another user's `HKCU` Run
  keys and some scheduled tasks need elevation, and shortcut targets are resolved
  through the shell, which may not be available in a locked-down session.
- The hidden compute check catches CPU hidden by a rootkit and VM/WSL load. Real
  per-process power readings (RAPL) aren't available to Windows programs without a
  driver, so that stays experimental and off by default.
- Network detection relies on ports and how long connections last, plus the
  cadence signal where per-connection counters can be read (Linux, or Windows as
  Administrator). TLS fingerprinting (JA4) needs a capture driver and isn't built.
- The CPU signal needs about 20 seconds of history. Until then a process shows
  "gathering samples".
- Miner strings in memory don't prove anything by themselves, because security
  tools carry miner signatures too. MinerSentry wants behavior to back them up and
  goes easier on trusted programs. Trusted means inside a system folder (matched
  by the whole folder name, so `C:\Program Files2` doesn't count) or validly
  signed. A signature counts for nothing when the program runs from Temp,
  Roaming, the Recycle Bin or Fonts, and the usual injection hosts never get the
  discount.
- The hidden compute baseline is learned at startup, so CPU that was already
  hidden when the session began looks normal. The VM/WSL check and the
  per-process signals still apply.
- Scanning the memory of protected processes and other users' processes needs
  Administrator. `minersentry-service --install` gives you that all the time. The
  same goes for reading their **arguments**: on this desktop 166 of 357 processes
  wouldn't share them without elevation, so a miner running as another user (or
  SYSTEM) is judged on behavior alone until you elevate.
- MinerSentry recognises itself by PID, and by file path when it's the packaged
  `.exe`. It used to skip anything *named* `MinerSentry.exe`, which meant a miner
  could vanish just by taking the name.
- The memory scan reads about 20 MiB per second (dozens of text searches per
  chunk; one combined regex was about 7x slower, so it stays this way). Processes
  up to 128 MiB, about the size of a miner, are read **in full**. Bigger ones get
  a fixed budget spread across their memory regions, unless they're holding a
  core and run from outside the system and program folders: those are read in
  full up to 768 MiB, at most once every 10 minutes. A test target padded to
  400 MiB with its strings buried in the middle went from Clean to Likely Miner
  with that change. A miner that pads itself past 768 MiB can still hide its
  strings in the gaps, though its dataset size, arguments, pool traffic and CPU
  use are unaffected. The ~2 GiB RandomX dataset is spotted by its size and
  never read.
- On Windows the OS reports how old a connection is (`Get-NetTCPConnection`), so
  even a short scan can tell an hours-old pool connection from a new one. Linux
  doesn't, so there "long-lived" means MinerSentry has watched it for
  `net_persist_seconds`. Reconnecting to the same address over and over counts on
  both.
- Large processes are only partly read, and some regions fail to read. The
  `--json` output has a `memory_coverage` block per process (`bounded` or
  `partial`, bytes read, failed regions) so you don't take a partial scan that
  found nothing for a clean bill of health.
- A miner running as a script under a signed interpreter (Python or Node, say)
  gets the interpreter's trust discount. That's a deliberate trade to avoid false
  alarms. The cpu, gpu and probe signals are never discounted.
- The hardware counter (`perf`) signal needs privileges. On Windows the trace
  needs Administrator, so it works in the SYSTEM watcher and an elevated window,
  and an unelevated session says so in the event log. A virtual machine without
  PMU passthrough has no counters at all. On Linux it needs
  `/proc/sys/kernel/perf_event_paranoid` set to 2 or lower (your own processes),
  or `CAP_PERFMON`/root (other users'). When it can't run it reports no data,
  never "clean".
- The `perf` thresholds come from a single Intel machine
  ([bench/pmu_calibration.md](bench/pmu_calibration.md)). AMD's L3 events haven't
  been verified and the Linux version hasn't run on real hardware yet. RandomX
  light mode (the 256 MiB cache trick) has a counter shape that ordinary SHA-256
  hashing over a buffer that fits in L3 shares, so on its own it scores nothing.
  Light mode also holds its cache, one private region of 256 MiB plus a 4 KiB
  heap header in the reference implementation. That size alone means little (a
  256 MiB numpy array matches it), but hashing doesn't come with one, so the
  shape next to that region makes a process *Suspicious*, and stops there because a Monero node verifying blocks runs
  RandomX in light mode too. The signal only convicts alongside something
  miner-specific. An earlier version
  counted cache misses per instruction, but real RandomX turned out to miss *less*
  than the Windows desktop compositor, so it could never have fired.
- There is still a floor. A miner throttled below the CPU threshold with no pool
  connection, name, strings, arguments or large dataset can get through. The
  `perf` signal will notice it but won't convict on its own.

## Testing

```bash
pip install -r requirements.txt
python -m pytest tests/          # unit + logic tests
```

## License

MIT. See [LICENSE](LICENSE).
