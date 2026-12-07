"""Headless MinerSentry runner.

Runs the behavioral engine for a fixed duration with no GUI and prints a
verdict summary (human table or JSON). Reused by the benchmark harness. It
mirrors the GUI's real detection path: a fast light-sampling loop builds CPU
history, a single memory sweep of the busy processes runs once the history has
warmed, and the final verdicts are read from the last light pass.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import threading
import time
from dataclasses import replace
from typing import Callable

from .config import Config
from .engine import Engine, ProcInfo
from . import gpu as gpu_mod
from . import containers as containers_mod
from . import procevents as procevents_mod
from . import persistence as persist_mod
from . import quarantine as quarantine_mod
from . import dnscache as dns_mod
from . import tamper as tamper_mod


def _sweep(e: Engine, targets: list[int]) -> None:
    """Deep-probe each target. One failure costs that PID only: with
    --gpu-only the scope is refreshed while this runs, and scan_memory raises
    for a PID that has left it, which used to end the whole sweep."""
    e.deep_sweep(targets)


def run_session(duration: float, cfg: Config | None = None,
                interval: float | None = None, deep: bool = True,
                gpu_sample: bool = False, force_pids: set[int] | None = None,
                progress: Callable[[float, list[ProcInfo]], None] | None = None,
                gpu_only: bool = False
                ) -> tuple[Engine, list[ProcInfo], dict[int, float]]:
    """Run the engine for `duration` seconds.

    Returns (engine, last results, first_detection) where first_detection maps a
    PID to the elapsed seconds at which it first scored non-Clean (time-to-detect).
    With `gpu_sample`, each pass also samples per-process GPU compute (slower, via
    typeperf on Windows, nvidia-smi pmon on Linux) so the headless scan can score the GPU signal like the GUI does.
    `force_pids` are always memory-scanned even if idle (so --pid genuinely targets
    those processes, not just filters the report).
    """
    e = Engine(cfg=cfg or Config.load(), gpu_only=gpu_only)
    e.start_pool_intel()
    e.start_connection_ages()
    if gpu_sample or gpu_only:
        e.start_gpu_sampler()
    e.start_cadence()
    # Processes that start and exit inside one pass are invisible to the poll;
    # this records them. Started here rather than in Engine() because it
    # spawns a helper process.
    e.start_procevents()
    interval = interval if interval is not None else e.cfg.scan_interval
    start = time.time()
    first_hit: dict[int, float] = {}
    deep_thread: threading.Thread | None = None
    scope_ok = False
    results: list[ProcInfo] = []
    deep_at = min(12.0, duration * 0.5)  # memory-sweep once history has warmed
    deep_every = max(10.0, duration / 4)  # and again, in case the first missed
    last_deep = 0.0

    def _record(elapsed: float) -> None:
        for r in results:
            if r.verdict != "Clean" and r.pid not in first_hit:
                first_hit[r.pid] = round(elapsed, 1)
        if progress:
            progress(elapsed, results)

    # Keep passing until the time is up AND the memory sweep has finished, so
    # the final verdict has both fresh CPU history and the sweep's results.
    while (time.time() - start < duration
           or (deep_thread is not None and deep_thread.is_alive())):
        t0 = time.time()
        elapsed = t0 - start
        if gpu_only:
            # The first query must succeed (an empty scope from a broken driver
            # would read as a clean scan). After that, a transient failure keeps
            # the last good scope instead of throwing away the whole session.
            try:
                e.set_gpu_scope(gpu_mod.compute_pids())
                scope_ok = True
            except RuntimeError as error:
                if not scope_ok:
                    raise
                print(f"warning: {error}; keeping the previous GPU scope",
                      file=sys.stderr)
        if deep and elapsed >= deep_at and (deep_thread is None
                                            or not deep_thread.is_alive()):
            # Memory sweep on its own thread (like the GUI) so CPU sampling keeps
            # its cadence; a synchronous sweep starved the CPU window of samples.
            #
            # Repeated, not once: the targets are chosen from the state at that
            # moment, and a process that is not yet ranked into the list (a busy
            # machine, a target that started late) would otherwise never be
            # memory-scanned for the rest of the session. Already-scanned PIDs
            # come from the cache, so a repeat sweep is cheap.
            if time.time() - last_deep >= deep_every:
                last_deep = time.time()
                targets = e.deep_scan_targets(force=force_pids)
                deep_thread = threading.Thread(
                    target=_sweep, args=(e, targets), daemon=True)
                deep_thread.start()
        results = e.scan_once(deep=False)
        _record(elapsed)
        # Keep a steady cadence: sleep only what is left of the interval. Sleeping
        # a full interval after a multi-second pass halved the sample rate.
        time.sleep(max(0.0, interval - (time.time() - t0)))
    if deep_thread is not None:
        results = e.scan_once(deep=False)   # fold in the finished memory sweep
        _record(time.time() - start)
    return e, results, first_hit


def match_quarantined(held: list[dict], wanted: str) -> list[dict]:
    """Quarantined files that `wanted` names. Pure.

    An exact original or stored path wins outright. Otherwise the file name
    is compared, so `--restore svc.exe` works when only one file of that name
    is held. Case-insensitive, as Windows paths are.
    """
    want = os.path.normcase(os.path.normpath(wanted.strip()))
    exact = [h for h in held
             if want in (os.path.normcase(os.path.normpath(h.get("original") or "")),
                         os.path.normcase(os.path.normpath(h.get("stored") or "")))]
    if exact:
        return exact
    leaf = os.path.basename(want)
    return [h for h in held
            if os.path.normcase(os.path.basename(h.get("original") or "")) == leaf]


def _coverage(r: ProcInfo) -> dict | None:
    """How much of the process's memory was actually read. A partial scan that
    found nothing is not the same as a full clean one, so say which it was."""
    m = r.mem_result
    if m is None:
        return None
    return {"status": m.coverage_status, "bytes_scanned": m.bytes_scanned,
            "regions_scanned": m.regions_scanned, "regions_failed": m.regions_failed,
            "error": m.error}


def summarize(e: Engine, results: list[ProcInfo], first_hit: dict[int, float],
              watch: str | None = None, pids: set[int] | None = None) -> dict:
    procs = []
    for r in results:
        if pids is not None:
            if r.pid not in pids:
                continue
        elif r.verdict == "Clean" and r.cpu < 2.0 and r.gpu < 2.0:
            continue
        if watch and watch.lower() not in r.name.lower():
            continue
        procs.append({
            "pid": r.pid, "name": r.name, "verdict": r.verdict, "score": r.score,
            "cpu": round(r.cpu, 1), "gpu": round(r.gpu, 1),
            "ttd_s": first_hit.get(r.pid),
            "signals": {s.name: s.score for s in r.signals if s.score > 0},
            "memory_coverage": _coverage(r),
            # Only present when there is one, so a host machine's output does
            # not gain a column of nulls.
            **({"container": {"runtime": r.container.runtime,
                              "id": r.container.id,
                              "pod": r.container.pod,
                              "label": r.container.label}}
               if getattr(r, "container", None) else {}),
        })
    procs.sort(key=lambda p: p["score"], reverse=True)
    rep = e.hidden_report
    return {
        "ncpu": e.ncpu,
        "likely_miners": sum(1 for p in procs if p["verdict"] == "Likely Miner"),
        "suspicious": sum(1 for p in procs if p["verdict"] == "Suspicious"),
        "hidden_compute": {"flagged": rep.flagged, "note": rep.note},
        # Processes that started and may already be gone. Reported apart
        # from the table on purpose: there is no row to put them on.
        "transient": procevents_mod.summarize(
            getattr(e, "transient", []),
            getattr(getattr(e, "cfg", None), "procevents_min_score", 45)),
        "transient_watch": getattr(e, "procevents_mode", "off"),
        # Whether per-connection byte counters could be read at all (Windows
        # needs Administrator), so a clean cadence signal is not over-read.
        "cadence_watch": getattr(e, "cadence_mode", "off"),
        # Grouped, because the container is the unit an operator acts on: four
        # busy PIDs in one pod is one thing to go and look at, not four.
        "containers": containers_mod.summarize(
            {r.pid: r.container for r in results
             if getattr(r, "container", None)},
            scores={r.pid: r.score for r in results}),
        "config_warnings": list(getattr(getattr(e, "cfg", None), "load_warnings", []) or []),
        "processes": procs,
    }


def _print_autostart(found: list[dict]) -> None:
    """Autostart findings as a short table; silence means nothing was found."""
    if not found:
        print("\nAutostart: no miner-like entries.")
        return
    print(f"\nAutostart: {len(found)} miner-like entr"
          f"{'y' if len(found) == 1 else 'ies'}")
    for f in found:
        print(f"  {f['score']:>3}  {f['kind']:<16} {f['name'][:34]:<34} {f['exe'][-44:]}")
        for label in f["labels"][:3]:
            print(f"       - {label}")
        print(f"       in {f['location']}")


def _print_dns(found: list[dict]) -> None:
    """Pool lookups in the resolver cache. Host-level: the cache does not
    record which process asked, so this corroborates and cannot convict."""
    real = [f for f in found if f["score"] > 0]
    if not real:
        notes = [f for f in found if f["score"] == 0]
        print("\nPool lookups: none in the resolver cache." if not notes
              else "\nPool lookups: " + notes[0]["detail"])
        return
    print(f"\nPool lookups: {len(real)} in the resolver cache "
          f"(no process attribution -- see which process holds a connection)")
    for f in real:
        print(f"  {f['score']:>3}  {f['detail'][:72]}")
        for label in f["labels"][:1]:
            print(f"       - {label}")


def _print_tamper(found: list[dict]) -> None:
    """Weakened defences: exclusions, disabled protection, hosts redirects."""
    real = [f for f in found if f["score"] > 0]
    if not real:
        notes = [f for f in found if f["score"] == 0]
        print("\nDefences: nothing tampered with." if not notes
              else "\nDefences: " + notes[0]["detail"])
        return
    print(f"\nDefences: {len(real)} finding(s)")
    for f in real:
        print(f"  {f['score']:>3}  {f['kind']:<20} {f['detail'][:60]}")
        for label in f["labels"][:2]:
            print(f"       - {label}")


def _report_autostart(cfg: Config, as_json: bool) -> int:
    entries = persist_mod.scan(cfg)
    flagged = tuple(e.exe for e in entries if e.exe)
    tampering = tamper_mod.summarize(tamper_mod.scan(cfg, flagged_paths=flagged))
    lookups = dns_mod.summarize(dns_mod.scan(cfg))
    found = persist_mod.summarize(entries)
    if as_json:
        print(json.dumps({"autostart": found, "defences": tampering,
                          "pool_lookups": lookups,
                          "config_warnings": list(cfg.load_warnings)}, indent=2))
    else:
        _print_autostart(found)
        _print_tamper(tampering)
        _print_dns(lookups)
    return 0


def _seconds(minimum: float):
    """An argparse type: a finite number of seconds, at least `minimum`.

    `--duration nan` or a negative duration skipped the scan loop entirely
    and printed an empty table: a scan that never ran, reported like a clean
    one. `--interval 0` scanned in a busy loop.
    """
    def parse(text: str) -> float:
        try:
            value = float(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
        if not math.isfinite(value) or value < minimum:
            raise argparse.ArgumentTypeError(f"must be a number of seconds, at least {minimum:g}")
        return value
    return parse


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Headless MinerSentry scan.")
    ap.add_argument("--duration", type=_seconds(1), default=25.0, help="seconds to run")
    ap.add_argument("--interval", type=_seconds(0.1), default=None,
                    help="seconds between passes")
    ap.add_argument("--watch", type=str, default=None, help="only report processes whose name contains this")
    ap.add_argument("--pid", type=int, action="append", default=None,
                    help="target these PIDs (repeatable): force a memory scan of each "
                         "even if idle, and report only them")
    ap.add_argument("--no-deep", action="store_true", help="skip the memory sweep")
    ap.add_argument("--gpu", action="store_true",
                    help="also sample per-process GPU compute each pass (slower)")
    ap.add_argument("--gpu-only", action="store_true",
                    help="scan only NVIDIA compute-context PIDs; implies --gpu; "
                         "fails if the NVIDIA process query is unavailable")
    ap.add_argument("--profile", choices=("desktop", "cloud"), default=None,
                    help="desktop (default): a known miner name alone is Suspicious; "
                         "cloud: a name alone stays Clean until load corroborates it")
    ap.add_argument("--config", type=str, default=None,
                    help="load tuning from this JSON file (trusted fully); default is "
                         "the admin config plus the restricted per-user config")
    ap.add_argument("--autostart", action="store_true",
                    help="also scan autostart locations (Run keys, tasks, services, "
                         "cron, systemd) for miner-like entries")
    ap.add_argument("--autostart-only", action="store_true",
                    help="scan ONLY autostart locations and exit (no process scan)")
    ap.add_argument("--autostart-remove", metavar="NAME",
                    help="disable or remove the autostart entry with this name "
                         "(reversible; recorded in the actions journal)")
    ap.add_argument("--autostart-undo", action="store_true",
                    help="undo the last autostart removal")
    # Reversible responses that previously existed only in the Python API.
    ap.add_argument("--block", metavar="IP",
                    help="block outbound traffic to this address (needs "
                         "Administrator/root; reversible with --unblock)")
    ap.add_argument("--unblock", metavar="IP",
                    help="remove a block this tool added")
    ap.add_argument("--blocked", action="store_true",
                    help="list the addresses this tool has blocked")
    ap.add_argument("--quarantined", action="store_true",
                    help="list the files in quarantine and where each came from")
    ap.add_argument("--restore", metavar="FILE",
                    help="put a quarantined file back; FILE is its original "
                         "path, its file name, or its path in quarantine")
    ap.add_argument("--check-update", action="store_true",
                    help="ask GitHub whether a newer release exists or a published "
                         "security advisory covers this version (exit 0: up to date, "
                         "1: could not check, 2: update or advisory)")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = ap.parse_args(argv)

    def _done(ok: bool, message: str, **extra) -> int:
        """Report an autostart action. With --json the answer is one object
        on stdout; these used to print sentences whatever --json said."""
        if args.json:
            print(json.dumps({"ok": ok, "message": message, **extra}, indent=2))
        else:
            print(message, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    if args.check_update:
        from . import updates
        status = updates.check()
        if args.json:
            print(json.dumps(status.as_dict(), indent=2))
        else:
            print(status.headline())
            for a in status.advisories:
                fixed = f", fixed in {a.fixed_in}" if a.fixed_in else ""
                print(f"  {a.ghsa_id} ({a.severity}{fixed}): {a.summary}")
                print(f"    {a.url}")
            if status.needs_attention:
                print(f"Download: {status.url}")
            if status.error and (status.needs_attention or status.latest):
                print(f"note: {status.error}", file=sys.stderr)
            for note in status.notes:
                print(f"note: {note}", file=sys.stderr)
        if status.needs_attention:
            return 2
        return 1 if status.error else 0

    if args.blocked:
        rows = quarantine_mod.blocked()
        if args.json:
            print(json.dumps({"blocked": rows}, indent=2))
        elif rows:
            for row in rows:
                print(f"{row['ip']:<40} blocked {row['ts']}")
        else:
            print("No addresses are blocked.")
        return 0

    if args.quarantined:
        rows = quarantine_mod.quarantined()
        if args.json:
            print(json.dumps({"quarantined": rows}, indent=2))
        elif rows:
            for row in rows:
                print(row["original"])
                print(f"    held as {row['stored']}")
        else:
            print("Nothing is in quarantine.")
        return 0

    if args.block:
        r = quarantine_mod.block_ip(args.block.strip())
        return _done(r.ok, r.message)

    if args.unblock:
        r = quarantine_mod.unblock_ip(args.unblock.strip())
        return _done(r.ok, r.message)

    if args.restore:
        held = quarantine_mod.quarantined()
        matches = match_quarantined(held, args.restore)
        if not matches:
            return _done(False, f"Nothing in quarantine matches {args.restore!r}. "
                                f"Run --quarantined to see what is held.")
        if len(matches) > 1:
            return _done(False, "That matches more than one quarantined file; "
                                "give the full original path:\n  " +
                                "\n  ".join(m["original"] for m in matches),
                         matches=[m["original"] for m in matches])
        r = quarantine_mod.restore_file(matches[0]["stored"])
        return _done(r.ok, r.message)

    if args.autostart_undo:
        records = persist_mod.removals()
        if not records:
            return _done(False, "Nothing to undo.")
        r = persist_mod.undo_removal(records[-1])
        return _done(r.ok, r.message)

    if args.autostart_remove:
        cfg = Config.load(args.config)
        wanted = args.autostart_remove.lower()
        found = [e for e in persist_mod.scan(cfg)
                 if wanted in e.name.lower()]
        if not found:
            return _done(False, f"No reported autostart entry matches "
                                f"{args.autostart_remove!r}. Run --autostart-only "
                                f"to see what was found.")
        if len(found) > 1:
            if args.json:
                return _done(False, "That matches more than one entry; be more specific.",
                             matches=[{"name": e.name, "kind": e.kind,
                                       "location": e.location} for e in found])
            print("That matches more than one entry; be more specific:", file=sys.stderr)
            for e in found:
                print(f"  {e.name}  ({e.kind}, {e.location})", file=sys.stderr)
            return 1
        r = persist_mod.remove_entry(found[0])
        rc = _done(r.ok, r.message)
        if r.ok and not args.json:
            print("Undo it with: minersentry-scan --autostart-undo")
        return rc

    if args.autostart_only:
        cfg = Config.load(args.config)
        for w in cfg.load_warnings:
            print(f"config: {w}", file=sys.stderr)
        return _report_autostart(cfg, as_json=args.json)

    if not args.json:
        print(f"MinerSentry headless scan - {args.duration:.0f}s ...", file=sys.stderr)
    pid_set = set(args.pid) if args.pid else None
    try:
        cfg = Config.load(args.config)
        for w in cfg.load_warnings:
            print(f"config: {w}", file=sys.stderr)
        if args.duration < cfg.net_persist_seconds:
            print(f"note: --duration {args.duration:.0f}s is shorter than "
                  f"{cfg.net_persist_seconds:.0f}s, so a pool connection can't be "
                  f"judged long-lived in this scan; it scores as weak evidence.",
                  file=sys.stderr)
        if args.profile:
            cfg = replace(cfg, profile=args.profile)
        e, results, first_hit = run_session(args.duration, cfg=cfg, interval=args.interval,
                                          deep=not args.no_deep, gpu_sample=args.gpu,
                                          force_pids=pid_set, gpu_only=args.gpu_only)
    except RuntimeError as error:
        print(f"Scan failed: {error}", file=sys.stderr)
        return 1
    report_pids = pid_set
    if args.gpu_only:
        report_pids = e.gpu_scope if pid_set is None else pid_set & e.gpu_scope
    try:
        return _report(e, results, first_hit, args, cfg, report_pids)
    finally:
        # The process-event helper holds a WMI subscription, and WMI has a
        # per-user quota on those. Leaking one per run took this machine to
        # "Quota violation", after which nothing could subscribe at all.
        e.close()


def _report(e, results, first_hit, args, cfg, report_pids) -> int:
    summary = summarize(e, results, first_hit, watch=args.watch, pids=report_pids)
    if args.autostart:
        entries = persist_mod.scan(cfg)
        summary["autostart"] = persist_mod.summarize(entries)
        summary["defences"] = tamper_mod.summarize(tamper_mod.scan(
            cfg, flagged_paths=tuple(e.exe for e in entries if e.exe)))
        summary["pool_lookups"] = dns_mod.summarize(dns_mod.scan(cfg))

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        gpu_note = "" if args.gpu or args.gpu_only else "  (GPU not sampled; pass --gpu)"
        print(f"\n{'PID':>7}  {'CPU%':>5} {'GPU%':>5} {'SCORE':>5}  {'VERDICT':<13} NAME")
        for p in summary["processes"]:
            ttd = f"  (detected +{p['ttd_s']}s)" if p["ttd_s"] is not None else ""
            print(f"{p['pid']:>7}  {p['cpu']:>5.0f} {p['gpu']:>5.0f} {p['score']:>5}  "
                  f"{p['verdict']:<13} {p['name']}{ttd}")
        if summary.get("transient"):
            print("\nStarted and already gone (no process left to score on "
                  "behaviour):")
            for t in summary["transient"]:
                print(f"  {t['score']:>3}  {t['name']} (pid {t['pid']}, "
                      f"parent {t['ppid']})")
                if t["cmdline"]:
                    print(f"       {t['cmdline'][:88]}")
                for label in t["labels"][:2]:
                    print(f"       - {label}")
        if summary.get("containers"):
            print("\nContainers:")
            for c in summary["containers"]:
                shown = ", ".join(str(x) for x in c["pids"][:8])
                more = f" (+{len(c['pids']) - 8})" if len(c["pids"]) > 8 else ""
                worst = f"  worst {c['worst']}" if c["worst"] else ""
                print(f"  {c['label']:<44} pid {shown}{more}{worst}")
        if summary["hidden_compute"]["flagged"]:
            print("\n[!] hidden compute: " + summary["hidden_compute"]["note"])
        print(f"\n{summary['likely_miners']} likely miner(s), "
              f"{summary['suspicious']} suspicious{gpu_note}")
        if args.autostart:
            _print_autostart(summary["autostart"])
            _print_tamper(summary["defences"])
            _print_dns(summary["pool_lookups"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
