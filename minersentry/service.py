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
import threading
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


def in_session_zero() -> bool:
    """Is this process in session 0, the services session?

    The installed watcher runs there as SYSTEM. Nothing in session 0 can show
    anything on a signed-in user's desktop: no tray icon, no toast. Windows
    accepts the toast without an error and shows it to no one.
    """
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes
        session = wintypes.DWORD()
        k32 = ctypes.windll.kernel32
        if not k32.ProcessIdToSessionId(k32.GetCurrentProcessId(), ctypes.byref(session)):
            return False
        return session.value == 0
    except (AttributeError, OSError):    # not really Windows
        return False


def _message_sessions(title: str, body: str) -> int:
    """Show a message box on every signed-in user's desktop, without waiting.
    Returns how many sessions it reached.

    WTSSendMessage is what `msg *` uses, and it is in every Windows edition;
    msg.exe is not in Home.
    """
    import ctypes
    from ctypes import wintypes

    class WTS_SESSION_INFOW(ctypes.Structure):
        _fields_ = [("SessionId", wintypes.DWORD), ("pWinStationName", wintypes.LPWSTR),
                    ("State", ctypes.c_int)]

    wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
    wts.WTSEnumerateSessionsW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                          ctypes.POINTER(ctypes.POINTER(WTS_SESSION_INFOW)),
                                          ctypes.POINTER(wintypes.DWORD)]
    wts.WTSSendMessageW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                    wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD,
                                    wintypes.DWORD, wintypes.DWORD,
                                    ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
    wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    WTS_ACTIVE = 0
    MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST = 0x30, 0x10000, 0x40000
    title = title.replace("\0", "")[:200]
    body = body.replace("\0", "")[:1500]
    info = ctypes.POINTER(WTS_SESSION_INFOW)()
    count = wintypes.DWORD()
    if not wts.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(info), ctypes.byref(count)):
        return 0
    reached = 0
    try:
        for i in range(count.value):
            s = info[i]
            if s.State != WTS_ACTIVE or s.SessionId == 0:
                continue
            response = wintypes.DWORD()
            if wts.WTSSendMessageW(None, s.SessionId, title, len(title) * 2, body,
                                   len(body) * 2,
                                   MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST, 0,
                                   ctypes.byref(response), False):
                reached += 1
    finally:
        wts.WTSFreeMemory(info)
    return reached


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
    if sys.platform == "win32" and in_session_zero():
        # The installed watcher. A toast from here "succeeds" and nobody
        # sees it, so it went to the log alone.
        try:
            if _message_sessions(title, body):
                return "session-message"
        except Exception:  # noqa: BLE001
            pass
        return "log-only"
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


def deep_targets(targets: list[int], swept: set[int], now: float, next_deep: float,
                 interval: float, eager=()) -> tuple[list[int], float]:
    """What the next background deep sweep covers, and when the one after it
    is due. Pure, so it is unit-tested.

    Every `interval`, all of `targets` (the engine's list: busy processes,
    pool-connected, miner-named and so on). In between, only targets never
    memory-scanned: a process that has just become busy is looked at on the
    next pass, not up to `interval` later. Each is scanned once that way, so
    a machine with many busy processes does not sweep continuously.

    `eager` are targets due their first whole read (Engine.wants_whole_read):
    a padded process swept before its CPU history said it was busy was only
    sampled, and waited for the timer; in a real run that took 126 s.
    """
    if now >= next_deep:
        return list(targets), now + interval
    want = set(eager)
    return [pid for pid in targets if pid not in swept or pid in want], next_deep


def _sweep(engine: Engine, pids: list[int], log: AuditLog) -> None:
    """One deep sweep, on its own thread. A failure is logged, never raised:
    it would only end this thread, and the next sweep tries again."""
    try:
        engine.deep_sweep(pids)
    except Exception as e:  # noqa: BLE001
        log.event(f"deep scan error: {type(e).__name__}: {e}")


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
    sweeper = None               # the background deep sweep, when one runs
    swept: set[int] = set()      # PIDs memory-scanned at least once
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
        # A single pass (once=True) memory-scans inline. The running watcher
        # does it on a thread, after the light pass, like the window: inline,
        # one deep pass over busy browsers took 30 to 90 s, the light passes
        # waited behind it, and a new miner took about three minutes to be
        # convicted instead of well under one.
        deep = once and cfg.deep_auto_interval > 0
        try:
            results = engine.scan_once(deep=deep)
            failed = False
        except Exception as e:  # noqa: BLE001 - a bad pass must not end the watch
            log.event(f"scan error: {type(e).__name__}: {e}")
            results = []
            failed = True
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
        # A failed pass saw no processes, not "every process exited":
        # pruning on it forgot what had been alerted, and the next pass
        # alerted on all of it again.
        live = {r.pid for r in results}
        if not failed:
            for pid in [p for p in alerted if p not in live]:
                alerted.pop(pid, None)
        if once:
            # The process-event helper holds a WMI subscription, and WMI has a
            # per-user quota on those. A once=True call that leaked one would
            # exhaust it over repeated runs.
            engine.close()
            return alerts
        if cfg.deep_auto_interval > 0 and (sweeper is None or not sweeper.is_alive()):
            targets = list(engine._deep_targets)
            pick, next_deep = deep_targets(
                targets, swept, now, next_deep, cfg.deep_auto_interval,
                eager=[pid for pid in targets if engine.wants_whole_read(pid)])
            if pick:
                swept.update(pick)
                sweeper = threading.Thread(target=_sweep, args=(engine, pick, log),
                                           name="deep-sweep", daemon=True)
                sweeper.start()
        if not failed:
            swept &= live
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


NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _schtasks(*args: str, timeout: float = 30) -> subprocess.CompletedProcess:
    """Run schtasks.exe without flashing a console from the windowed exe."""
    return subprocess.run([winpaths.tool("schtasks"), *args], capture_output=True,
                          text=True, timeout=timeout, creationflags=NO_WINDOW)


def _ancestors() -> set[int]:
    """This process and the ones above it: never stopped as a "leftover
    watcher", since the window that asked for the reinstall may itself be
    running from the installed copy."""
    import psutil
    out = {os.getpid()}
    try:
        for p in psutil.Process().parents():
            out.add(p.pid)
    except Exception:  # noqa: BLE001
        pass
    return out


def _processes_running(path: str) -> list:
    """Processes started from `path`, other than this one and its parents."""
    import psutil
    keep = _ancestors()
    want = os.path.normcase(os.path.abspath(path))
    found = []
    for p in psutil.process_iter(["exe"]):
        exe = winpaths.image_path(p.pid) or p.info.get("exe")
        if p.pid in keep or not exe:
            continue
        if os.path.normcase(os.path.abspath(exe)) == want:
            found.append(p)
    return found


# How an administrator asks the installed watcher to exit cleanly. Only
# Administrators and SYSTEM may signal it, and creating a Global object
# takes a privilege ordinary users don't have, so a user can neither stop
# the watcher this way nor create the event first to squat on it.
STOP_EVENT = "Global\\MinerSentryWatcherStop"
STOP_EVENT_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
_stop_handle = None              # kept open for the life of the watcher


ERROR_ALREADY_EXISTS = 183
SYSTEM_SID = "S-1-5-18"
# Set when the stop event already existed, created by someone other than
# SYSTEM: the owner's SID. Something made it first to stop the watcher.
stop_event_squatter: str | None = None


def kernel_object_owner(handle) -> str | None:
    """The owner SID ("S-1-5-18") of a kernel object, or None. Windows only."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes
    try:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        adv.GetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD,
                                        ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
                                        ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.POINTER(ctypes.c_void_p)]
        adv.GetSecurityInfo.restype = wintypes.DWORD
        adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION = 6, 0x1
        owner, sd = ctypes.c_void_p(), ctypes.c_void_p()
        if adv.GetSecurityInfo(handle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                               ctypes.byref(owner), None, None, None, ctypes.byref(sd)) != 0:
            return None
        try:
            text = wintypes.LPWSTR()
            if not adv.ConvertSidToStringSidW(owner, ctypes.byref(text)):
                return None
            try:
                return text.value
            finally:
                k32.LocalFree(text)
        finally:
            k32.LocalFree(sd)
    except (AttributeError, OSError):
        return None


def listen_for_stop(grace: float = 10.0) -> bool:
    """Exit cleanly when an administrator signals `STOP_EVENT`. Returns
    whether the watcher is listening.

    Killing the packaged watcher leaves the folder it unpacked into: only
    its first process deletes that, and only after the second exits, and
    the folder's permissions let no one but SYSTEM remove it later. Asked to
    stop instead, the watcher exits like Ctrl+C and the folder goes with it.
    If it hasn't exited after `grace` seconds it leaves at once.
    """
    global _stop_handle
    if sys.platform != "win32":
        return False
    import _thread
    import ctypes
    import threading
    from ctypes import wintypes

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32.CreateEventW.restype = wintypes.HANDLE
        k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL,
                                     wintypes.LPCWSTR]
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.ResetEvent.argtypes = [wintypes.HANDLE]
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        sd = ctypes.c_void_p()
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                STOP_EVENT_SDDL, 1, ctypes.byref(sd), None):
            return False
        sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd, False)
        ctypes.set_last_error(0)
        handle = k32.CreateEventW(ctypes.byref(sa), True, False, STOP_EVENT)
        existed = ctypes.get_last_error() == ERROR_ALREADY_EXISTS
        k32.LocalFree(sd)
        if not handle:
            return False
        # An event that already exists comes back with ITS creator's DACL,
        # not ours. Any user may create objects in Global\ (measured), so
        # one created first by anything running as a user let that user set
        # it, and stop the watcher every time the task restarted it. Only one
        # SYSTEM made is listened to; otherwise there is no graceful stop and
        # an administrator's stop falls back to ending the task.
        if existed:
            owner = kernel_object_owner(handle)
            if owner != SYSTEM_SID:
                global stop_event_squatter
                stop_event_squatter = owner or "unknown"
                k32.CloseHandle.argtypes = [wintypes.HANDLE]
                k32.CloseHandle(handle)
                return False
        # The task starts the watcher only when nothing else runs it, so a
        # request still set is left over from the copy before this one.
        k32.ResetEvent(handle)
    except (AttributeError, OSError):
        return False
    _stop_handle = handle

    def wait():
        if k32.WaitForSingleObject(handle, 0xFFFFFFFF) != 0:
            return
        _thread.interrupt_main()
        time.sleep(grace)
        os._exit(0)
    threading.Thread(target=wait, name="stop-request", daemon=True).start()
    return True


def _ask_watcher_to_stop() -> bool:
    """Signal `STOP_EVENT`. False if no watcher is listening (none running,
    or one from before 1.0.4) or this process may not signal it."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenEventW.restype = wintypes.HANDLE
        k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
        k32.SetEvent.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        EVENT_MODIFY_STATE = 0x0002
        handle = k32.OpenEventW(EVENT_MODIFY_STATE, False, STOP_EVENT)
        if not handle:
            return False
        try:
            return bool(k32.SetEvent(handle))
        finally:
            k32.CloseHandle(handle)
    except (AttributeError, OSError):
        return False


def _stop_watcher(path: str | None, wait: float = 15.0) -> None:
    """Stop the watcher so its program can be replaced or deleted.

    The task is disabled first: it repeats every minute, and would otherwise
    start the watcher again between stopping it and replacing or deleting
    its program. Registering it again (`/create /f`) enables it.

    The packaged watcher is asked to exit (`listen_for_stop`), so it takes
    the folder it unpacked into with it. One that doesn't, such as a
    watcher from before 1.0.4, is ended through Task Scheduler and then
    killed: the packaged exe runs as two processes and `/end` stops only
    the first.
    """
    import psutil
    try:
        _schtasks("/change", "/tn", TASK_NAME, "/disable")
    except Exception:  # noqa: BLE001 - not installed is the common case
        pass
    if path and _processes_running(path) and _ask_watcher_to_stop():
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and _processes_running(path):
            time.sleep(0.25)
    try:
        _schtasks("/end", "/tn", TASK_NAME)
    except Exception:  # noqa: BLE001
        pass
    if not path:
        return
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline and _processes_running(path):
        time.sleep(0.25)
    left = _processes_running(path)
    for p in left:
        try:
            p.kill()
        except Exception:  # noqa: BLE001
            pass
    psutil.wait_procs(left, timeout=5)
    sweep_unpacked()


def _session_of(pid: int) -> int | None:
    """The Windows session a process runs in, or None if it can't be read."""
    try:
        import ctypes
        from ctypes import wintypes
        session = wintypes.DWORD()
        if ctypes.windll.kernel32.ProcessIdToSessionId(pid, ctypes.byref(session)):
            return session.value
    except (AttributeError, OSError):
        pass
    return None


# A file only MinerSentry's packaged program unpacks (see MinerSentry.spec),
# so a sweep never deletes another program's folder.
BUNDLE_MARKER = os.path.join("minersentry", "BUNDLE")


def _ours(folder: str) -> bool:
    """Is `folder` an unpack folder of MinerSentry's packaged program? Builds
    before 1.0.4 carry no marker; they are known by psutil's sources
    unpacked beside Tk, which the spec has always bundled."""
    if os.path.isfile(os.path.join(folder, BUNDLE_MARKER)):
        return True
    return (os.path.isfile(os.path.join(folder, "psutil", "__init__.py")) and
            os.path.isfile(os.path.join(folder, "_tkinter.pyd")))


_ADMIN_OWNERS = ("S-1-5-18", "S-1-5-32-544")   # SYSTEM, Administrators


def _system_temp_dirs() -> list[str]:
    """Where the packaged program unpacks when it runs as SYSTEM."""
    win = winpaths.windows_dir()
    return [os.path.join(win, "SystemTemp"), os.path.join(win, "Temp")]


def sweep_unpacked(roots: list[str] | None = None, min_age: float = 10.0) -> list[str]:
    """Delete the folders the packaged watcher unpacked into and left behind.
    Returns the ones deleted.

    The one-file exe unpacks into a _MEI folder in its temp folder, and its
    first process deletes it when the program exits. Ended from outside (by
    Task Scheduler, at shutdown, or by a reinstall) that never happens, and
    every stop left about 30 MB in the SYSTEM temp folder.

    A folder is deleted only if it is owned by SYSTEM or Administrators, is
    MinerSentry's (`_ours`), isn't a link, wasn't just created, isn't this
    process's own, and can be renamed:
    Windows refuses to rename a folder while a file in it is open, so a
    folder a running copy still uses is left alone.
    """
    if sys.platform != "win32":
        return []
    import re
    import shutil
    import stat
    ours = getattr(sys, "_MEIPASS", "")
    ours = os.path.normcase(os.path.abspath(ours)) if ours else ""
    removed = []
    for root in roots if roots is not None else _system_temp_dirs():
        try:
            entries = list(os.scandir(root))
        except OSError:
            continue
        for e in entries:
            m = re.fullmatch(r"_MEI[0-9A-Fa-f]+(-stale)?", e.name)
            if not m:
                continue
            if os.path.normcase(os.path.abspath(e.path)) == ours:
                continue
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISDIR(st.st_mode) or \
                    getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                continue
            # Any user may create folders in C:\Windows\Temp (measured), so a
            # name and a marker file inside prove nothing. One owned by the
            # user, deleted by SYSTEM, let the user swap a subfolder for a
            # junction mid-delete and have SYSTEM delete wherever it led. A
            # folder the packaged watcher unpacked is owned by SYSTEM (or
            # Administrators), and a user can neither create one nor write in it.
            if winpaths.file_owner_sid(e.path) not in _ADMIN_OWNERS:
                continue
            if m.group(1):
                # Renamed by an earlier sweep whose delete didn't finish.
                doomed = e.path
            else:
                if time.time() - st.st_mtime < min_age:
                    continue
                if not _ours(e.path):
                    continue
                doomed = e.path + "-stale"
                try:
                    os.rename(e.path, doomed)
                except OSError:
                    continue
            shutil.rmtree(doomed, ignore_errors=True)
            removed.append(e.path)
    return removed


def take_over_watcher() -> list[int]:
    """Stop any other copy of the packaged watcher in session 0, then sweep
    up unpacked folders left behind. Returns the PIDs it stopped.

    Task Scheduler starts the watcher only when the task has no running
    instance (IgnoreNew), so another copy running alongside this one is not
    the task's. Ending the task (an administrator can) kills only the first
    of the packaged program's two processes: the second kept watching with
    nothing tracking it, and the next start of the task made a duplicate.
    The copy the task just started is the one to keep.

    Only the packaged program on Windows: a source install is a single
    process that `/end` stops outright.
    """
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        return []
    import psutil
    mine = _ancestors()
    try:
        mine |= {c.pid for c in psutil.Process().children(recursive=True)}
    except Exception:  # noqa: BLE001
        pass
    others = [p for p in _processes_running(sys.executable)
              if p.pid not in mine and _session_of(p.pid) == 0]
    for p in others:
        try:
            p.kill()
        except Exception:  # noqa: BLE001
            pass
    if others:
        psutil.wait_procs(others, timeout=5)
    sweep_unpacked()
    return [p.pid for p in others]


def _retry(action, attempts: int = 20, delay: float = 0.25):
    """Run `action`, retrying OSError for a few seconds: a just-ended
    process can hold its program file open briefly."""
    for i in range(attempts):
        try:
            return action()
        except OSError:
            if i == attempts - 1:
                raise
            time.sleep(delay)
    return None


def _copy_into_program_files() -> tuple[str | None, str]:
    """Copy the running MinerSentry.exe into Program Files. (path, error)."""
    import shutil
    dest = installed_exe_path()
    try:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if not (os.path.exists(dest) and os.path.samefile(sys.executable, dest)):
            _retry(lambda: shutil.copy2(sys.executable, dest))
    except OSError as e:
        return None, f"could not copy MinerSentry into {os.path.dirname(dest)}: {e}."
    return dest, ""


# Who may do what to the task: Administrators and SYSTEM everything, every
# signed-in user read it (the window shows whether the watcher is running),
# nobody else anything. Explicit, so it does not depend on the defaults.
# Read only, not read and execute: with execute, an unelevated `schtasks
# /end` stopped the watcher. With read only, `/end` reports success and
# changes nothing, and `/run` is refused (checked on a real install).
TASK_SDDL = "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;AU)"


def task_xml(target_argv: list[str] | None = None, start: str | None = None) -> str:
    """The scheduled task's definition. Pure, so it is unit-tested.

    `schtasks /create /sc onstart`, used until 1.0.3, takes the defaults
    for everything it has no flag for. Three of them are wrong for a
    watcher: it does not start on battery power, it is stopped when a laptop
    is unplugged, and it is ended after 72 hours. So on a laptop it often
    never ran, and nothing watched past the third day of uptime. It was also
    never restarted after a crash. This definition sets all of those.

    Besides the boot trigger, a trigger from `start` (the install time)
    repeats every minute, so a watcher that stopped for any reason that
    isn't a crash (an administrator ended it, it exited) is back within a
    minute. While it runs, IgnoreNew makes the repeat a no-op. Users other
    than administrators can't end or start it at all (`TASK_SDDL`).
    """
    from xml.sax.saxutils import escape
    argv = target_argv or _run_target()
    start = escape(start or time.strftime("%Y-%m-%dT%H:%M:%S"))
    command = escape(argv[0])
    arguments = escape(subprocess.list2cmdline(argv[1:]))
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        '  <RegistrationInfo>\n'
        '    <Description>MinerSentry background watcher: detects cryptominers while '
        'the MinerSentry window is closed.</Description>\n'
        f'    <SecurityDescriptor>{TASK_SDDL}</SecurityDescriptor>\n'
        '  </RegistrationInfo>\n'
        '  <Triggers>\n'
        '    <BootTrigger><Enabled>true</Enabled></BootTrigger>\n'
        '    <TimeTrigger>\n'
        '      <Repetition><Interval>PT1M</Interval>'
        '<StopAtDurationEnd>false</StopAtDurationEnd></Repetition>\n'
        f'      <StartBoundary>{start}</StartBoundary>\n'
        '      <Enabled>true</Enabled>\n'
        '    </TimeTrigger>\n'
        '  </Triggers>\n'
        '  <Principals>\n'
        '    <Principal id="Author">\n'
        '      <UserId>S-1-5-18</UserId>\n'
        '      <RunLevel>HighestAvailable</RunLevel>\n'
        '    </Principal>\n'
        '  </Principals>\n'
        '  <Settings>\n'
        '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n'
        '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n'
        '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n'
        '    <AllowHardTerminate>true</AllowHardTerminate>\n'
        '    <StartWhenAvailable>true</StartWhenAvailable>\n'
        '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n'
        '    <IdleSettings>\n'
        '      <StopOnIdleEnd>false</StopOnIdleEnd>\n'
        '      <RestartOnIdle>false</RestartOnIdle>\n'
        '    </IdleSettings>\n'
        '    <AllowStartOnDemand>true</AllowStartOnDemand>\n'
        '    <Enabled>true</Enabled>\n'
        '    <Hidden>false</Hidden>\n'
        '    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n'
        '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n'
        '    <Priority>7</Priority>\n'
        '    <RestartOnFailure>\n'
        '      <Interval>PT1M</Interval>\n'
        '      <Count>999</Count>\n'
        '    </RestartOnFailure>\n'
        '  </Settings>\n'
        '  <Actions Context="Author">\n'
        '    <Exec>\n'
        f'      <Command>{command}</Command>\n'
        f'      <Arguments>{arguments}</Arguments>\n'
        '    </Exec>\n'
        '  </Actions>\n'
        '</Task>\n'
    )


def _create_task(target_argv: list[str] | None) -> tuple[bool, str]:
    """Register the task from `task_xml`. The XML goes to a folder only an
    administrator can write (`private_temp_dir`): written to the user's
    %TEMP%, it could be swapped for another SYSTEM task before schtasks read
    it."""
    import tempfile
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False,
                                         encoding="utf-16",
                                         dir=winpaths.private_temp_dir()) as f:
            f.write(task_xml(target_argv))
            path = f.name
    except OSError as e:
        return False, f"could not write the task definition: {e}"
    try:
        r = _schtasks("/create", "/tn", TASK_NAME, "/xml", path, "/f")
    except Exception as e:  # noqa: BLE001
        return False, f"schtasks failed: {type(e).__name__}: {e}"
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if r.returncode != 0:
        return False, f"schtasks failed: {(r.stderr or r.stdout).strip()[:300]}"
    return True, ""


def _resume_task() -> None:
    """Undo `_stop_watcher` after a failed install or uninstall, so a
    working watcher isn't left disabled."""
    for args in (("/change", "/tn", TASK_NAME, "/enable"), ("/run", "/tn", TASK_NAME)):
        try:
            _schtasks(*args)
        except Exception:  # noqa: BLE001 - nothing was installed
            pass


def install() -> tuple[bool, str]:
    """Install the watcher to start at boot with full privileges, and start
    it. Running it again replaces an older install."""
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
            # A running watcher holds the installed program open, so an
            # update could not replace it.
            _stop_watcher(installed_exe_path())
            dest, err = _copy_into_program_files()
            if dest is None:
                _resume_task()
                return False, err
            target_argv = [dest, "--service"]
            where = f" from {dest}"
        else:
            _stop_watcher(None)
        ok, err = _create_task(target_argv)
        if not ok:
            _resume_task()
            return False, err
        try:
            started = _schtasks("/run", "/tn", TASK_NAME)
            running = started.returncode == 0
            why_not = (started.stderr or started.stdout).strip()[:200]
        except Exception as e:  # noqa: BLE001
            running, why_not = False, f"{type(e).__name__}: {e}"
        head = f"Installed the background watcher. It runs as SYSTEM{where} and starts at every boot"
        if running:
            return True, head + ". It is running now."
        return True, head + f". It could not be started now ({why_not}); it will start at the next boot."
    path = os.path.join("/etc/systemd/system", SYSTEMD_UNIT)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(systemd_unit())
    except OSError as e:
        return False, f"could not write {path}: {e}"
    return True, (f"Wrote {path}. Enable it with: systemctl daemon-reload && "
                  f"systemctl enable --now {SYSTEMD_UNIT}")


def _delete_later(path: str) -> bool:
    """Ask Windows to delete `path` at the next restart."""
    import ctypes
    MOVEFILE_DELAY_UNTIL_REBOOT = 0x4
    try:
        return bool(ctypes.windll.kernel32.MoveFileExW(path, None,
                                                       MOVEFILE_DELAY_UNTIL_REBOOT))
    except Exception:  # noqa: BLE001
        return False


def _remove_installed_program() -> str:
    """Delete the installed copy. Returns a sentence for the result, or ""."""
    dest = installed_exe_path()
    if not os.path.exists(dest):
        return ""
    try:
        _retry(lambda: os.remove(dest))
    except OSError as e:
        if _delete_later(dest):
            return f" {dest} is in use and will be deleted at the next restart."
        return f" Could not delete {dest}: {e}."
    folder = os.path.dirname(dest)
    try:
        os.rmdir(os.path.join(folder, "tmp"))
    except OSError:
        pass
    return f" Deleted {dest}."


def uninstall() -> tuple[bool, str]:
    """Stop the watcher, remove its task, and delete the installed program.

    The `state` folder next to it is kept: it holds what an elevated
    MinerSentry quarantined and the record of how to undo it.
    """
    if not is_elevated():
        return False, "Removing the background service needs Administrator / root."
    if sys.platform == "win32":
        _stop_watcher(installed_exe_path())
        try:
            r = _schtasks("/delete", "/tn", TASK_NAME, "/f")
        except Exception as e:  # noqa: BLE001
            _resume_task()
            return False, f"schtasks failed: {type(e).__name__}: {e}"
        missing = False
        if r.returncode != 0:
            now = watcher_state()
            missing = not now.installed and not now.error
        if r.returncode != 0 and not missing:
            _resume_task()
            return False, f"schtasks failed: {(r.stderr or r.stdout).strip()[:300]}"
        removed = _remove_installed_program()
        head = ("The background watcher was not installed." if missing
                else "Stopped and removed the background watcher.")
        return True, head + removed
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


# -- what is installed now ---------------------------------------------------
# Get-ScheduledTask's State is an enum name (Ready, Running, Disabled), the
# same in every Windows language; schtasks' own output is translated.
TASK_STATE_SCRIPT = (
    "try {"
    " $t = Get-ScheduledTask -TaskPath '\\' -TaskName '" + TASK_NAME + "' -ErrorAction Stop;"
    " $s = $t.Settings;"
    " [pscustomobject]@{found=$true; state=[string]$t.State;"
    " execute=[string]$t.Actions[0].Execute; arguments=[string]$t.Actions[0].Arguments;"
    " user=[string]$t.Principal.UserId; limit=[string]$s.ExecutionTimeLimit;"
    " noBattery=[bool]$s.DisallowStartIfOnBatteries;"
    " stopBattery=[bool]$s.StopIfGoingOnBatteries} | ConvertTo-Json -Compress"
    "} catch {"
    " if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { '{\"found\":false}' }"
    " else { @{error=[string]$_.Exception.Message} | ConvertTo-Json -Compress }"
    "}"
)


class WatcherState:
    """What `TASK_STATE_SCRIPT` found, judged."""

    def __init__(self, installed: bool = False, running: bool = False, command: str = "",
                 problems: tuple[str, ...] = (), error: str = "",
                 outdated: bool | None = None) -> None:
        self.installed = installed
        self.running = running
        self.command = command
        self.problems = problems       # reasons to reinstall
        self.error = error
        self.outdated = outdated       # installed copy differs from this program

    @property
    def needs_reinstall(self) -> bool:
        return self.installed and (bool(self.problems) or bool(self.outdated))

    def summary(self) -> str:
        if self.error:
            return f"unknown ({self.error})"
        if not self.installed:
            return "not installed"
        text = "installed, " + ("running" if self.running else "not running")
        if self.outdated:
            text += "; it is an older or different MinerSentry than this one"
        if self.problems:
            text += "; " + "; ".join(self.problems)
        return text


def _duration_text(iso: str) -> str:
    """'PT72H' as '72 hours', 'P3D' as '3 days'. Pure."""
    import re
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?", iso or "")
    if not m:
        return iso
    names = ("day", "hour", "minute", "second")
    parts = [f"{int(v)} {n}{'s' if int(v) != 1 else ''}"
             for v, n in zip(m.groups(), names) if v and int(v)]
    return ", ".join(parts) or iso


def parse_task_state(text: str) -> WatcherState:
    """Judge the JSON `TASK_STATE_SCRIPT` prints. Pure."""
    import json
    try:
        data = json.loads((text or "").strip() or "null")
    except ValueError:
        return WatcherState(error="unreadable task information")
    if not isinstance(data, dict):
        return WatcherState(error="unreadable task information")
    if data.get("error"):
        return WatcherState(error=str(data["error"])[:200])
    if not data.get("found"):
        return WatcherState(installed=False)
    command = str(data.get("execute") or "").strip().strip('"')
    problems = []
    limit = str(data.get("limit") or "").strip()
    if limit and limit != "PT0S":
        problems.append(f"Windows stops it after {_duration_text(limit)}")
    if data.get("noBattery"):
        problems.append("it does not start on battery power")
    if data.get("stopBattery"):
        problems.append("it stops when the computer goes on battery")
    if command and not _admin_only_location(command):
        problems.append(f"it runs {command}, which users can change")
    return WatcherState(installed=True, running=data.get("state") == "Running",
                        command=command, problems=tuple(problems))


def _admin_only_location(path: str) -> bool:
    from .config import program_files
    roots = (program_files(), winpaths.windows_dir())
    return any(_under(path, root) for root in roots)


def _same_file_contents(a: str, b: str) -> bool:
    import hashlib

    def digest(path: str) -> tuple[int, str]:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return os.path.getsize(path), h.hexdigest()
    return digest(a) == digest(b)


def watcher_state() -> WatcherState:
    """Is the watcher installed, running, and current? Windows only; needs
    no elevation."""
    if sys.platform != "win32":
        installed = os.path.exists(os.path.join("/etc/systemd/system", SYSTEMD_UNIT))
        return WatcherState(installed=installed)
    try:
        r = powershell.run(TASK_STATE_SCRIPT, timeout=30)
    except Exception as e:  # noqa: BLE001
        return WatcherState(error=f"{type(e).__name__}: {e}")
    state = parse_task_state(r.stdout)
    if state.installed and getattr(sys, "frozen", False) and state.command:
        try:
            state.outdated = not _same_file_contents(state.command, sys.executable)
        except OSError:
            state.outdated = None
    return state


def status() -> str:
    if sys.platform == "win32":
        return watcher_state().summary() + f" (elevated={is_elevated()})"
    return ("installed" if os.path.exists(os.path.join("/etc/systemd/system", SYSTEMD_UNIT))
            else "not installed") + f" (root={is_elevated()})"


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

    if in_session_zero():
        stopped = take_over_watcher()
        if stopped:
            print(f"stopped an untracked watcher copy: {stopped}", file=sys.stderr)
        listen_for_stop()
    cfg = Config.load(args.config)
    for w in cfg.load_warnings:
        print(f"config: {w}", file=sys.stderr)
    if stop_event_squatter and not args.no_alerts:
        # The watcher's event lines go nowhere (there is no window), and this
        # one means something is working to switch it off: tell the user.
        notify("MinerSentry: something tried to stop the background watcher",
               f"Another program ({stop_event_squatter}) created the watcher's "
               "stop signal before it started, which would have let it stop the "
               "watcher at will. The watcher ignored it and keeps running. "
               "Run a full scan.", cfg)
    print(f"MinerSentry watching (elevated={is_elevated()}); "
          f"detections go to {AuditLog().path}", file=sys.stderr)
    icon = None
    # Session 0 has no desktop to put an icon on.
    if not args.no_tray and not in_session_zero():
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
