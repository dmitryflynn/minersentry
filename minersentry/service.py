"""Background monitoring: a headless watcher, alerts, and install/uninstall.

Until now MinerSentry only protected you while its window was open, and only
saw what the logged-in user can see. Two consequences, both found by attacking
it: close the window and detection stops, and a miner running as SYSTEM or as
another user hands over neither its memory nor its arguments, so it is judged
on CPU shape alone (170 of 352 processes on one desktop were unreadable
unelevated).

This module fixes both by running the engine continuously, and by installing it
to start at boot as SYSTEM (Windows) or root (Linux) — which is also the only
honest form of self-protection available: a miner running as the user cannot
kill a SYSTEM service, while a user-level watchdog it can kill is theatre.

No new dependencies. Installation drives `schtasks` on Windows and writes a
systemd unit on Linux; alerting prefers a Windows toast, falls back to `msg`,
and always records to the detection log.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
import time

from . import dnscache as dns_mod
from . import persistence as persist_mod
from . import powershell
from . import winpaths
from . import tray as tray_mod
from .audit import AuditLog
from .config import Config
from .engine import Engine
from .quarantine import is_elevated

TASK_NAME = "MinerSentry"
SYSTEMD_UNIT = "minersentry.service"


# -- alerting ---------------------------------------------------------------
# The toast's text arrives in the environment and the script never changes.
#
# It used to be pasted into single-quoted strings with ' doubled. PowerShell
# also ends a single-quoted string at the typographic quotes U+2018, U+2019,
# U+201A and U+201B, so a process named  xmrig’;<command>;’.exe  closed the
# string and ran <command>. The watcher runs as SYSTEM and the body carries
# the detected process's name, which whoever planted the binary chooses: a
# local privilege escalation. Same class as #93; same fix.
TOAST_SCRIPT = (
    "[void][Windows.UI.Notifications.ToastNotificationManager,"
    "Windows.UI.Notifications,ContentType=WindowsRuntime];"
    "$x=[Windows.UI.Notifications.ToastNotificationManager]::"
    "GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
    "$n=$x.GetElementsByTagName('text');"
    "$n[0].AppendChild($x.CreateTextNode($env:MINERSENTRY_TOAST_TITLE))|Out-Null;"
    "$n[1].AppendChild($x.CreateTextNode($env:MINERSENTRY_TOAST_BODY))|Out-Null;"
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
    "'Microsoft.WindowsPowerShell').Show("
    "[Windows.UI.Notifications.ToastNotification]::new($x))"
)


def _toast_env(title: str, body: str) -> dict[str, str]:
    """The toast's text, as environment variables. Pure.

    A NUL cannot be passed in an environment block, and nothing a person
    reads needs one.
    """
    return {"MINERSENTRY_TOAST_TITLE": title.replace("\0", ""),
            "MINERSENTRY_TOAST_BODY": body.replace("\0", "")}


def _split_command(cmd: str) -> list[str]:
    """Split `notify_command` the way the platform's shell would.

    shlex.split is POSIX-only: backslashes are escapes there, so an unquoted
    C:\\tools\\alert.exe became C:toolsalert.exe and never started.
    """
    if sys.platform != "win32":
        return shlex.split(cmd)
    parts = shlex.split(cmd, posix=False)
    return [p[1:-1] if len(p) >= 2 and p[0] == p[-1] == '"' else p for p in parts]


def notify(title: str, body: str, cfg: Config | None = None) -> str:
    """Raise a desktop alert, best effort. Returns which channel was used.

    A detection is always in the log already; this is the part that reaches
    someone who is not looking at the log.
    """
    cfg = cfg or Config()
    cmd = (cfg.notify_command or "").strip()
    if cmd:
        try:
            subprocess.run(_split_command(cmd) + [title, body], timeout=15,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return "command"
        except Exception:  # noqa: BLE001 - alerting must never break monitoring
            pass
    if sys.platform == "win32":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            r = powershell.run(TOAST_SCRIPT, timeout=20, env=_toast_env(title, body))
            if r.returncode == 0:
                return "toast"
        except Exception:  # noqa: BLE001
            pass
        try:
            subprocess.run([winpaths.tool("msg"), "*", f"{title}: {body}"], timeout=15,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           creationflags=flags)
            return "msg"
        except Exception:  # noqa: BLE001
            pass
    else:
        for args in (["notify-send", title, body],
                     ["wall", f"{title}: {body}"]):
            try:
                subprocess.run(args, timeout=15, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
                return args[0]
            except Exception:  # noqa: BLE001
                continue
    return "log-only"


# -- the watcher ------------------------------------------------------------
def should_alert(verdict: str, min_verdict: str) -> bool:
    """Is `verdict` at least as serious as `min_verdict`? Pure."""
    rank = {"Clean": 0, "Suspicious": 1, "Likely Miner": 2}
    return rank.get(verdict, 0) >= rank.get(min_verdict, 2) > 0


def run(cfg: Config | None = None, once: bool = False,
        alert: bool = True, audit: AuditLog | None = None, icon=None) -> int:
    """Monitor until stopped. Returns the number of alerts raised."""
    cfg = cfg or Config.load()
    log = audit or AuditLog()
    engine = Engine(cfg=cfg, audit=log)
    # Record processes that start and exit inside one pass. The watcher is
    # where this matters most: it runs for days, so a burst miner the poll
    # never samples is exactly what it should be catching.
    engine.start_procevents()
    engine.start_pool_intel()
    engine.start_connection_ages()
    if cfg.gpu_enabled:
        engine.start_gpu_sampler(on_error=log.event)
    engine.start_cadence()
    for w in cfg.load_warnings:
        log.event("config: " + w)
    if not is_elevated():
        log.event("not elevated: memory and arguments of other users' processes "
                  "are unreadable, so those are judged on behaviour alone")
    alerted: dict[int, str] = {}
    seen_autostart: set[str] = set()
    alerted_transient: set[tuple[int, float]] = set()
    seen_lookups: set[str] = set()
    alerts = 0
    next_deep = 0.0
    next_persist = 0.0
    next_tamper = 0.0            # check on the first pass: no blind window
    installed_at_start = status().startswith("installed")
    while True:
        now = time.time()
        if cfg.persistence_enabled and cfg.persistence_interval > 0 and now >= next_persist:
            next_persist = now + cfg.persistence_interval
            try:
                current = set()
                for e in persist_mod.scan(cfg):
                    key = f"{e.kind}:{e.location}:{e.name}"
                    current.add(key)
                    if key in seen_autostart:
                        continue
                    seen_autostart.add(key)
                    alerts += 1
                    log.record_detection(pid=0, name=e.name, exe=e.exe, score=e.score,
                                         verdict="Autostart", signals=[
                                             (e.kind, e.score, "; ".join(e.labels[:3]))])
                    if alert:
                        notify("MinerSentry: miner-like autostart entry",
                               f"{e.summary} (score {e.score}/100)", cfg)
                # Forget entries that are gone, so one that is RE-CREATED
                # alerts again. A miner that rewrites its Run key after you
                # delete it is exactly what a watcher should keep saying.
                seen_autostart &= current
            except Exception as e:  # noqa: BLE001
                log.event(f"autostart scan: {type(e).__name__}: {e}")
            # Pool lookups in the resolver cache, on the same timer. A
            # host-level finding: the cache does not record which process
            # asked, so this is logged and alerted once per hostname rather
            # than attributed to a PID.
            try:
                current_dns = set()
                for f in dns_mod.scan(cfg):
                    if f.score <= 0:
                        continue
                    current_dns.add(f.hostname)
                    if f.hostname in seen_lookups:
                        continue
                    seen_lookups.add(f.hostname)
                    log.event(f"pool lookup {f.score}: {f.detail}")
                    if alert:
                        notify("MinerSentry: a mining pool was looked up",
                               f"{f.detail}\nThe resolver cache does not say "
                               f"which process asked.", cfg)
                # A cache entry expires; if the name is resolved again that is
                # a fresh lookup and worth saying again.
                seen_lookups &= current_dns
            except Exception as e:  # noqa: BLE001
                log.event(f"dns cache scan: {type(e).__name__}: {e}")
        # Tamper check: if our own autostart entry disappears while we are
        # running, something removed it. Say so instead of dying quietly.
        if installed_at_start and cfg.tamper_check_interval > 0 and now >= next_tamper:
            next_tamper = now + cfg.tamper_check_interval
            # Only a definite "not installed" is a removal. status() answers
            # "unknown: ..." when schtasks is slow or will not start, and
            # treating that as deletion raised a false alarm and then
            # stopped checking for the rest of the run.
            if status().startswith("not installed"):
                installed_at_start = False
                log.event("tamper: MinerSentry's autostart entry was removed while running")
                if alert:
                    notify("MinerSentry: autostart entry removed",
                           "Something deleted the scheduled task / unit that starts "
                           "MinerSentry at boot. Reinstall with --install.", cfg)
        deep = cfg.deep_auto_interval > 0 and now >= next_deep
        if deep:
            next_deep = now + cfg.deep_auto_interval
        try:
            results = engine.scan_once(deep=deep)
        except Exception as e:  # noqa: BLE001 - a bad pass must not end the watch
            log.event(f"scan error: {type(e).__name__}: {e}")
            results = []
        # Transient processes: alert once each. The engine has already
        # journalled them, so this is only the notification.
        transient = list(getattr(engine, "transient", []))
        for t in transient:
            key = (t.pid, t.ts)
            if key in alerted_transient:
                continue
            alerted_transient.add(key)
            if alert:
                notify("MinerSentry: a miner-like process started and exited",
                       f"{t.summary} (score {t.score}/100)", cfg)
        # The engine keeps the last 500; remembering more than it holds only
        # grew this set for as long as the watcher ran, which is days.
        alerted_transient &= {(t.pid, t.ts) for t in transient}
        for r in results:
            if not should_alert(r.verdict, cfg.notify_min_verdict):
                continue
            if alerted.get(r.pid) == r.verdict:
                continue           # already told them about this process
            alerted[r.pid] = r.verdict
            alerts += 1
            if alert:
                title = f"MinerSentry: {r.verdict}"
                body = f"{r.name} (pid {r.pid}) scored {r.score}/100 — {r.signal_summary}"
                if not (icon and icon.notify(title, body)):
                    notify(title, body, cfg)
        live = {r.pid for r in results}
        for pid in [p for p in alerted if p not in live]:
            alerted.pop(pid, None)
        if once:
            # The process-event helper holds a WMI subscription, and WMI has a
            # per-user quota on those. A once=True call that leaked one would
            # exhaust it over repeated runs.
            engine.close()
            return alerts
        time.sleep(max(0.5, cfg.scan_interval))


# -- installation -----------------------------------------------------------
def _run_target() -> list[str]:
    """How to start the watcher again, as an argv list."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--service"]
    return [sys.executable, "-m", "minersentry.service", "--run"]


# -- where the watcher may be installed from ---------------------------------
# The watcher runs as SYSTEM / root, so whatever file it starts from has to be
# one only an administrator can change. `--install` used to register whatever
# MinerSentry was run from, typically the user's Downloads folder; anything
# running as that user, a miner included, could then replace the program and
# run as SYSTEM at the next boot. It also defeated the point of the watcher,
# "a miner running as you cannot stop it".
INSTALLED_EXE = "MinerSentry.exe"


def installed_exe_path() -> str:
    """Where the packaged program is copied for the SYSTEM task."""
    from .config import program_files
    return os.path.join(program_files(), "MinerSentry", INSTALLED_EXE)


def _under(path: str, root: str) -> bool:
    try:
        real = os.path.normcase(os.path.realpath(path))
        base = os.path.normcase(os.path.realpath(root))
        return os.path.commonpath([real, base]) == base
    except ValueError:
        return False


def posix_path_is_root_only(path: str) -> str:
    """"" if `path` and every directory above it are root-owned and not
    group- or world-writable; otherwise why not. Linux / Unix only."""
    real = os.path.realpath(path)
    current = real
    while True:
        try:
            st = os.stat(current)
        except OSError as e:
            return f"{current}: {e}"
        if st.st_uid != 0:
            return f"{current} is not owned by root"
        if st.st_mode & 0o022:
            return f"{current} is writable by users other than root"
        parent = os.path.dirname(current)
        if parent == current:
            return ""
        current = parent


def unsafe_install_reason() -> str:
    """Why the code the watcher would run is writable by non-administrators,
    or "" if it is not. The packaged Windows program is copied into Program
    Files instead, so it is never refused for this."""
    package = os.path.dirname(os.path.abspath(__file__))
    if sys.platform == "win32":
        if getattr(sys, "frozen", False):
            return ""
        from .config import program_files
        safe = (program_files(), winpaths.windows_dir())
        for what, path in (("Python", sys.executable), ("the minersentry package", package)):
            if not any(_under(path, root) for root in safe):
                return (f"{what} is at {path}, which users can write to. Install "
                        f"Python and MinerSentry for all users under Program Files, "
                        f"or use the packaged MinerSentry.exe, which installs itself "
                        f"there.")
        return ""
    for what, path in (("Python", sys.executable), ("the minersentry package", package)):
        why = posix_path_is_root_only(path)
        if why:
            return (f"{what} ({path}) is not root-only: {why}. Install MinerSentry "
                    f"system-wide (root-owned) before installing the service.")
    return ""


def _copy_into_program_files() -> tuple[str | None, str]:
    """Copy the running MinerSentry.exe into Program Files. (path, error)."""
    import shutil
    dest = installed_exe_path()
    try:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if not (os.path.exists(dest) and os.path.samefile(sys.executable, dest)):
            shutil.copy2(sys.executable, dest)
    except OSError as e:
        return None, (f"could not copy MinerSentry into {os.path.dirname(dest)}: {e}. "
                      f"If the service is running, stop it first "
                      f"(schtasks /end /tn {TASK_NAME}).")
    return dest, ""


def schtasks_create_args(task: str = TASK_NAME, target_argv: list[str] | None = None
                         ) -> list[str]:
    """The schtasks command used to install. Pure, so it is unit-tested."""
    argv = target_argv or _run_target()
    target = " ".join(f'"{a}"' if " " in a else a for a in argv)
    return [winpaths.tool("schtasks"), "/create", "/tn", task, "/tr", target,
            "/sc", "onstart", "/ru", "SYSTEM", "/rl", "HIGHEST", "/f"]


def systemd_unit(exec_start: str | None = None) -> str:
    """The systemd unit written on Linux. Pure, so it is unit-tested."""
    target = exec_start or " ".join(_run_target())
    return (
        "[Unit]\n"
        "Description=MinerSentry behavioral cryptominer detector\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={target}\n"
        "Restart=always\n"
        "RestartSec=10\n"
        "User=root\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def install() -> tuple[bool, str]:
    """Install the watcher to start at boot with full privileges."""
    if not is_elevated():
        return False, ("Installing the background service needs Administrator "
                       "(Windows) or root (Linux): it runs as SYSTEM/root so a "
                       "miner running as you cannot stop it, and so it can read "
                       "other users' processes.")
    why = unsafe_install_reason()
    if why:
        return False, "Not installed: " + why
    if sys.platform == "win32":
        target_argv = None
        where = ""
        if getattr(sys, "frozen", False):
            dest, err = _copy_into_program_files()
            if dest is None:
                return False, err
            target_argv = [dest, "--service"]
            where = f" from {dest}"
        try:
            r = subprocess.run(schtasks_create_args(target_argv=target_argv),
                               capture_output=True, text=True, timeout=30)
        except Exception as e:  # noqa: BLE001
            return False, f"schtasks failed: {type(e).__name__}: {e}"
        if r.returncode != 0:
            return False, f"schtasks failed: {(r.stderr or r.stdout).strip()[:300]}"
        return True, (f"Installed scheduled task '{TASK_NAME}' (runs as SYSTEM at "
                      f"startup{where}). Start it now with: schtasks /run /tn {TASK_NAME}")
    path = os.path.join("/etc/systemd/system", SYSTEMD_UNIT)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(systemd_unit())
    except OSError as e:
        return False, f"could not write {path}: {e}"
    return True, (f"Wrote {path}. Enable it with: systemctl daemon-reload && "
                  f"systemctl enable --now {SYSTEMD_UNIT}")


def uninstall() -> tuple[bool, str]:
    if not is_elevated():
        return False, "Removing the background service needs Administrator / root."
    if sys.platform == "win32":
        try:
            r = subprocess.run([winpaths.tool("schtasks"), "/delete", "/tn", TASK_NAME, "/f"],
                               capture_output=True, text=True, timeout=30)
        except Exception as e:  # noqa: BLE001
            return False, f"schtasks failed: {type(e).__name__}: {e}"
        if r.returncode != 0:
            return False, f"schtasks failed: {(r.stderr or r.stdout).strip()[:300]}"
        return True, f"Removed scheduled task '{TASK_NAME}'."
    path = os.path.join("/etc/systemd/system", SYSTEMD_UNIT)
    try:
        subprocess.run(["systemctl", "disable", "--now", SYSTEMD_UNIT],
                       capture_output=True, timeout=30)
    except Exception:  # noqa: BLE001
        pass
    try:
        os.remove(path)
    except FileNotFoundError:
        return True, "Nothing installed."
    except OSError as e:
        return False, f"could not remove {path}: {e}"
    return True, f"Removed {path}."


def status() -> str:
    if sys.platform == "win32":
        try:
            r = subprocess.run([winpaths.tool("schtasks"), "/query", "/tn", TASK_NAME],
                               capture_output=True, text=True, timeout=20)
            return ("installed" if r.returncode == 0 else "not installed") + \
                (f" (elevated={is_elevated()})")
        except Exception as e:  # noqa: BLE001
            return f"unknown: {type(e).__name__}: {e}"
    return ("installed" if os.path.exists(os.path.join("/etc/systemd/system", SYSTEMD_UNIT))
            else "not installed") + f" (root={is_elevated()})"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="MinerSentry background monitoring (install, remove, or run).")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--run", action="store_true", help="monitor in the foreground")
    g.add_argument("--install", action="store_true",
                   help="start at boot as SYSTEM/root (needs admin)")
    g.add_argument("--uninstall", action="store_true", help="remove it (needs admin)")
    g.add_argument("--status", action="store_true", help="is it installed?")
    ap.add_argument("--no-alerts", action="store_true", help="log detections only")
    ap.add_argument("--no-tray", action="store_true", help="run without a tray icon")
    ap.add_argument("--config", default=None, help="load tuning from this file")
    args = ap.parse_args(argv)

    if args.status:
        print(status())
        return 0
    if args.install:
        ok, msg = install()
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    if args.uninstall:
        ok, msg = uninstall()
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    cfg = Config.load(args.config)
    for w in cfg.load_warnings:
        print(f"config: {w}", file=sys.stderr)
    print(f"MinerSentry watching (elevated={is_elevated()}); "
          f"detections go to {AuditLog().path}", file=sys.stderr)
    icon = None
    if not args.no_tray:
        icon = _tray(cfg)
    try:
        run(cfg=cfg, alert=not args.no_alerts, icon=icon)
    except KeyboardInterrupt:
        return 0
    finally:
        if icon:
            icon.stop()
    return 0


def _tray(cfg: Config):
    """A tray icon with the few things worth doing from there."""
    stop = []

    def open_log():
        path = AuditLog().path
        if sys.platform == "win32" and os.path.exists(path):
            os.startfile(path)  # noqa: S606 - the user asked to see their own log

    def scan_autostart():
        found = persist_mod.scan(cfg)
        notify("MinerSentry: autostart scan",
               f"{len(found)} miner-like entr{'y' if len(found) == 1 else 'ies'} found"
               if found else "No miner-like autostart entries.", cfg)

    icon = tray_mod.TrayIcon(tooltip="MinerSentry — watching", items=[
        tray_mod.MenuItem("Open detection log", open_log),
        tray_mod.MenuItem("Scan autostart now", scan_autostart),
        tray_mod.MenuItem("", None),
        tray_mod.MenuItem("Stop watching", lambda: stop.append(True) or os._exit(0)),
    ])
    if not icon.start():
        print(f"note: no tray icon ({icon.error})", file=sys.stderr)
        return None
    return icon


if __name__ == "__main__":
    raise SystemExit(main())
