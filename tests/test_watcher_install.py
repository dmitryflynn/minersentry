"""Installing, updating and removing the background watcher (#116, #117).

The task used to be created with `schtasks /create /sc onstart`, whose
defaults kept it from starting on battery, stopped it when a laptop was
unplugged, and ended it after 72 hours. These pin the definition that
replaced it, and the install / uninstall sequence, without registering
anything real.
"""

import json
import os
import sys
import time
import xml.etree.ElementTree as ET
from types import SimpleNamespace

import pytest

from minersentry import gui, service

WINDOWS = sys.platform == "win32"
NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
EXE = r"C:\Program Files\MinerSentry\MinerSentry.exe"


def parsed(xml_text):
    return ET.fromstring(xml_text.split("\n", 1)[1])


# == the task definition =======================================================
def test_the_watcher_runs_on_battery_forever_and_restarts():
    root = parsed(service.task_xml([EXE, "--service"]))
    s = root.find("t:Settings", NS)
    assert s.findtext("t:DisallowStartIfOnBatteries", namespaces=NS) == "false"
    assert s.findtext("t:StopIfGoingOnBatteries", namespaces=NS) == "false"
    assert s.findtext("t:ExecutionTimeLimit", namespaces=NS) == "PT0S"
    assert s.findtext("t:StartWhenAvailable", namespaces=NS) == "true"
    assert s.find("t:RestartOnFailure", NS) is not None
    assert s.findtext("t:Enabled", namespaces=NS) == "true"


def test_it_runs_as_system_at_boot():
    root = parsed(service.task_xml([EXE, "--service"]))
    assert root.find("t:Triggers/t:BootTrigger", NS) is not None
    principal = root.find("t:Principals/t:Principal", NS)
    assert principal.findtext("t:UserId", namespaces=NS) == "S-1-5-18"
    assert principal.findtext("t:RunLevel", namespaces=NS) == "HighestAvailable"


def test_the_command_and_arguments_are_kept_apart():
    root = parsed(service.task_xml([EXE, "--service"]))
    assert root.findtext("t:Actions/t:Exec/t:Command", namespaces=NS) == EXE
    assert root.findtext("t:Actions/t:Exec/t:Arguments", namespaces=NS) == "--service"


def test_xml_special_characters_in_a_path_cannot_change_the_definition():
    odd = r"C:\Program Files\A&B <x>\MinerSentry.exe"
    root = parsed(service.task_xml([odd, "--service"]))
    assert root.findtext("t:Actions/t:Exec/t:Command", namespaces=NS) == odd
    assert len(root.findall("t:Actions/t:Exec", NS)) == 1


def test_a_source_install_quotes_arguments():
    root = parsed(service.task_xml([r"C:\Program Files\Python\python.exe", "-m",
                                    "minersentry.service", "--run"]))
    assert root.findtext("t:Actions/t:Exec/t:Arguments",
                         namespaces=NS) == "-m minersentry.service --run"


# == install and uninstall, with nothing real registered =======================
@pytest.fixture
def fake_windows(monkeypatch, tmp_path):
    """A packaged exe in Downloads, Program Files in tmp, schtasks recorded."""
    if not WINDOWS:
        pytest.skip("Windows install")
    download = tmp_path / "Downloads" / "MinerSentry.exe"
    download.parent.mkdir()
    download.write_bytes(b"new program")
    dest = tmp_path / "Program Files" / "MinerSentry" / "MinerSentry.exe"
    private = tmp_path / "Program Files" / "MinerSentry" / "tmp"
    monkeypatch.setattr(service, "is_elevated", lambda: True)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(download))
    monkeypatch.setattr(service, "installed_exe_path", lambda: str(dest))

    def private_dir():
        private.mkdir(parents=True, exist_ok=True)
        return str(private)
    monkeypatch.setattr(service.winpaths, "private_temp_dir", private_dir)
    monkeypatch.setattr(service, "_processes_running", lambda path: [])
    swept = []
    monkeypatch.setattr(service, "sweep_unpacked", lambda *a, **k: swept.append(1) or [])
    calls = []
    results = {}

    def run(args, **kwargs):
        verb = args[1]
        entry = {"args": args}
        if verb == "/create":
            xml_path = args[args.index("/xml") + 1]
            entry["xml_dir"] = os.path.dirname(xml_path)
            with open(xml_path, encoding="utf-16") as f:
                entry["xml"] = f.read()
        calls.append(entry)
        return results.get(verb, SimpleNamespace(returncode=0, stdout="", stderr=""))
    monkeypatch.setattr(service.subprocess, "run", run)
    return SimpleNamespace(download=download, dest=dest, private=private, calls=calls,
                           results=results, swept=swept)


def verbs(calls):
    return [c["args"][1] for c in calls]


def test_install_stops_the_old_watcher_copies_registers_and_starts(fake_windows):
    ok, msg = service.install()
    assert ok, msg
    assert verbs(fake_windows.calls) == ["/change", "/end", "/create", "/run"]
    assert fake_windows.calls[0]["args"][-1] == "/disable"   # the repeat can't restart it
    assert fake_windows.dest.read_bytes() == b"new program"
    assert fake_windows.swept                                # its unpack folder goes
    created = fake_windows.calls[2]
    command = parsed(created["xml"]).findtext("t:Actions/t:Exec/t:Command", namespaces=NS)
    assert command == str(fake_windows.dest)
    assert "running now" in msg


def test_the_task_definition_is_written_where_only_admins_can_write(fake_windows):
    service.install()
    created = fake_windows.calls[2]
    assert created["xml_dir"] == str(fake_windows.private)
    assert os.listdir(fake_windows.private) == []          # and deleted after


def test_reinstall_replaces_an_older_installed_copy(fake_windows):
    fake_windows.dest.parent.mkdir(parents=True)
    fake_windows.dest.write_bytes(b"old program")
    assert service.install()[0]
    assert fake_windows.dest.read_bytes() == b"new program"


def test_a_failed_registration_is_reported(fake_windows):
    fake_windows.results["/create"] = SimpleNamespace(returncode=1, stdout="",
                                                      stderr="ERROR: Access is denied.")
    ok, msg = service.install()
    assert not ok and "Access is denied" in msg
    # The old watcher, stopped for the update, is enabled and started again.
    assert verbs(fake_windows.calls) == ["/change", "/end", "/create", "/change", "/run"]
    assert fake_windows.calls[3]["args"][-1] == "/enable"


def test_installed_but_not_started_says_when_it_will_start(fake_windows):
    fake_windows.results["/run"] = SimpleNamespace(returncode=1, stdout="",
                                                   stderr="ERROR: no")
    ok, msg = service.install()
    assert ok and "next boot" in msg


def test_uninstall_stops_removes_the_task_and_deletes_the_program(fake_windows):
    fake_windows.dest.parent.mkdir(parents=True)
    fake_windows.dest.write_bytes(b"program")
    ok, msg = service.uninstall()
    assert ok, msg
    assert verbs(fake_windows.calls) == ["/change", "/end", "/delete"]
    assert not fake_windows.dest.exists()
    assert "Deleted" in msg


def test_uninstall_keeps_the_quarantine_folder(fake_windows):
    state = fake_windows.dest.parent / "state"
    state.mkdir(parents=True)
    (state / "held.bin").write_bytes(b"x")
    fake_windows.dest.write_bytes(b"program")
    assert service.uninstall()[0]
    assert (state / "held.bin").exists()


def test_uninstall_when_nothing_is_installed_is_not_an_error(fake_windows, monkeypatch):
    fake_windows.results["/delete"] = SimpleNamespace(returncode=1, stdout="",
                                                      stderr="ERROR: not found")
    monkeypatch.setattr(service, "watcher_state",
                        lambda: service.WatcherState(installed=False))
    ok, msg = service.uninstall()
    assert ok and "was not installed" in msg


def test_an_in_use_program_is_deleted_at_the_next_restart(fake_windows, monkeypatch):
    fake_windows.dest.parent.mkdir(parents=True)
    fake_windows.dest.write_bytes(b"program")
    monkeypatch.setattr(service, "_retry", lambda action, **k: (_ for _ in ()).throw(
        PermissionError("in use")))
    later = []
    monkeypatch.setattr(service, "_delete_later", lambda p: later.append(p) or True)
    ok, msg = service.uninstall()
    assert ok and later == [str(fake_windows.dest)] and "next restart" in msg


@pytest.mark.skipif(not WINDOWS, reason="Windows install")
def test_stopping_never_touches_this_process_or_its_parents():
    import psutil
    me = psutil.Process()
    path = me.exe()
    assert all(p.pid not in service._ancestors() for p in service._processes_running(path))
    assert os.getpid() in service._ancestors()


# == reading what is installed =================================================
def state(**data):
    return service.parse_task_state(json.dumps({"found": True, **data}))


@pytest.mark.skipif(not WINDOWS, reason="Windows install locations")
def test_a_good_install():
    s = state(state="Running", execute=EXE, limit="PT0S", noBattery=False, stopBattery=False)
    assert s.installed and s.running and not s.problems and not s.needs_reinstall


def test_a_1_0_3_install_is_flagged_for_reinstall():
    s = state(state="Ready", execute=EXE, limit="PT72H", noBattery=True, stopBattery=True)
    assert s.needs_reinstall
    assert "Windows stops it after 72 hours" in s.problems
    assert "it does not start on battery power" in s.problems


@pytest.mark.skipif(not WINDOWS, reason="Windows install locations")
def test_a_1_0_1_install_from_downloads_is_flagged():
    s = state(state="Ready", execute=r"C:\Users\x\Downloads\MinerSentry.exe", limit="PT0S")
    assert any("which users can change" in p for p in s.problems)


def test_not_installed_and_errors():
    assert not service.parse_task_state('{"found": false}').installed
    assert service.parse_task_state('{"error": "Access is denied"}').error
    assert service.parse_task_state("garbage").error
    assert service.parse_task_state("").error


@pytest.mark.parametrize("iso,text", [("PT72H", "72 hours"), ("P3D", "3 days"),
                                      ("PT1H30M", "1 hour, 30 minutes"), ("odd", "odd")])
def test_durations_read_like_english(iso, text):
    assert service._duration_text(iso) == text


# == the window's wording ======================================================
@pytest.mark.parametrize("s,words,button", [
    (service.WatcherState(installed=False), "Not installed", "Install"),
    (service.WatcherState(installed=True, running=True, command=EXE), "running as SYSTEM",
     "Reinstall"),
    (service.WatcherState(installed=True, running=False, command=EXE), "not running",
     "Reinstall"),
    (service.WatcherState(installed=True, outdated=True), "older or different", "Reinstall"),
    (service.WatcherState(installed=True, problems=("it does not start on battery power",)),
     "battery", "Reinstall"),
    (service.WatcherState(error="boom"), "Could not read", "Install"),
])
def test_watcher_text(s, words, button):
    message, _colour, label = gui.watcher_text(s)
    assert words in message and label == button


def test_the_window_relaunches_the_same_program(monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", r"C:\Users\x\Downloads\MinerSentry.exe")
    program, params = gui._program_and_params(["--service", "--install"])
    assert program == sys.executable and params == "--service --install"
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    program, params = gui._program_and_params(["--service", "--install"])
    assert params.endswith("main.py --service --install") or \
        params.endswith('main.py" --service --install')


# == alerts from the installed watcher ==========================================
def test_session_zero_alerts_go_to_the_signed_in_desktops(monkeypatch):
    """In session 0 a toast is accepted and shown to no one, so the SYSTEM
    watcher's alerts reached nobody. They go to each user's session now."""
    monkeypatch.setattr(service.sys, "platform", "win32")
    monkeypatch.setattr(service, "in_session_zero", lambda: True)
    sent = []
    monkeypatch.setattr(service, "_message_sessions",
                        lambda title, body: sent.append((title, body)) or 1)
    monkeypatch.setattr(service.powershell, "run",
                        lambda *a, **k: pytest.fail("no toast from session 0"))
    assert service.notify("MinerSentry: x", "body", service.Config()) == "session-message"
    assert sent == [("MinerSentry: x", "body")]


def test_session_zero_with_nobody_signed_in_is_log_only(monkeypatch):
    monkeypatch.setattr(service.sys, "platform", "win32")
    monkeypatch.setattr(service, "in_session_zero", lambda: True)
    monkeypatch.setattr(service, "_message_sessions", lambda title, body: 0)
    monkeypatch.setattr(service.subprocess, "run",
                        lambda *a, **k: pytest.fail("nothing else to try from session 0"))
    assert service.notify("MinerSentry: x", "body", service.Config()) == "log-only"


def test_a_signed_in_session_is_not_session_zero():
    assert service.in_session_zero() is False


def test_only_administrators_and_system_may_change_the_task():
    root = parsed(service.task_xml([EXE, "--service"]))
    sddl = root.findtext("t:RegistrationInfo/t:SecurityDescriptor", namespaces=NS)
    assert sddl == service.TASK_SDDL
    assert sddl.startswith("D:P")                 # nothing inherited
    aces = sddl[3:].strip("()").split(")(")
    full = {a.split(";")[-1] for a in aces if ";FA;" in f";{a.split(';')[2]};"}
    assert full == {"BA", "SY"}
    assert "A;;FR;;;AU" in aces                   # users may only read it


# == a watcher that ends comes back, once ======================================
def test_the_task_repeats_every_minute_so_an_ended_watcher_comes_back():
    """Any signed-in user can `schtasks /end` a SYSTEM task whatever its
    permissions say. The repeating trigger starts it again within a minute,
    and IgnoreNew makes the repeat a no-op while it runs."""
    root = parsed(service.task_xml([EXE, "--service"], start="2026-12-06T12:00:00"))
    t = root.find("t:Triggers/t:TimeTrigger", NS)
    assert t is not None
    assert t.findtext("t:Repetition/t:Interval", namespaces=NS) == "PT1M"
    assert t.find("t:Repetition/t:Duration", NS) is None          # indefinitely
    assert t.findtext("t:StartBoundary", namespaces=NS) == "2026-12-06T12:00:00"
    assert t.findtext("t:Enabled", namespaces=NS) == "true"
    assert root.findtext("t:Settings/t:MultipleInstancesPolicy",
                         namespaces=NS) == "IgnoreNew"
    assert root.find("t:Triggers/t:BootTrigger", NS) is not None  # still starts at boot


def test_the_start_boundary_defaults_to_now_and_is_well_formed():
    import re
    root = parsed(service.task_xml([EXE, "--service"]))
    start = root.findtext("t:Triggers/t:TimeTrigger/t:StartBoundary", namespaces=NS)
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", start)


class FakeProc:
    def __init__(self, pid):
        self.pid = pid
        self.killed = False

    def kill(self):
        self.killed = True


@pytest.fixture
def frozen_watcher(monkeypatch):
    """The packaged watcher in session 0: processes 100 and 101, child 102."""
    monkeypatch.setattr(service.sys, "platform", "win32")
    monkeypatch.setattr(service.sys, "frozen", True, raising=False)
    monkeypatch.setattr(service.sys, "executable", EXE)
    monkeypatch.setattr(service, "_ancestors", lambda: {100, 101})
    import psutil
    monkeypatch.setattr(psutil.Process, "children",
                        lambda self, recursive=False: [SimpleNamespace(pid=102)])
    monkeypatch.setattr(psutil, "wait_procs", lambda procs, timeout=None: (procs, []))
    swept = []
    monkeypatch.setattr(service, "sweep_unpacked", lambda *a, **k: swept.append(1) or [])
    return SimpleNamespace(monkeypatch=monkeypatch, swept=swept)


def test_an_untracked_watcher_copy_is_stopped(frozen_watcher):
    """Ending the task kills only the first of the packaged program's two
    processes. The second kept running, untracked, and the next start made a
    duplicate. The copy the task just started takes over."""
    orphan = FakeProc(200)
    frozen_watcher.monkeypatch.setattr(service, "_processes_running", lambda path: [orphan])
    frozen_watcher.monkeypatch.setattr(service, "_session_of", lambda pid: 0)
    assert service.take_over_watcher() == [200]
    assert orphan.killed and frozen_watcher.swept


def test_the_window_or_another_users_copy_is_never_stopped(frozen_watcher):
    """MinerSentry.exe running in a signed-in session is someone's window."""
    window = FakeProc(300)
    frozen_watcher.monkeypatch.setattr(service, "_processes_running", lambda path: [window])
    frozen_watcher.monkeypatch.setattr(service, "_session_of", lambda pid: 1)
    assert service.take_over_watcher() == [] and not window.killed


def test_this_watchers_own_processes_are_never_stopped(frozen_watcher):
    mine = [FakeProc(101), FakeProc(102)]                # parent bootloader, own child
    frozen_watcher.monkeypatch.setattr(service, "_processes_running", lambda path: mine)
    frozen_watcher.monkeypatch.setattr(service, "_session_of", lambda pid: 0)
    assert service.take_over_watcher() == []
    assert not any(p.killed for p in mine)


def test_a_source_install_has_nothing_to_take_over(monkeypatch):
    monkeypatch.setattr(service.sys, "frozen", False, raising=False)
    monkeypatch.setattr(service, "_processes_running",
                        lambda path: pytest.fail("a source install is one process"))
    assert service.take_over_watcher() == []


# == folders a stopped watcher unpacked into ===================================
def unpacked(root, name, marker=True, age=3600):
    folder = root / name
    (folder / "minersentry").mkdir(parents=True)
    (folder / "python313.dll").write_bytes(b"x")
    if marker:
        (folder / "minersentry" / "BUNDLE").write_text("MinerSentry")
    old = time.time() - age
    os.utime(folder, (old, old))
    return folder


@pytest.fixture
def temp_root(monkeypatch, tmp_path):
    monkeypatch.setattr(service.sys, "platform", "win32")
    monkeypatch.setattr(service.sys, "_MEIPASS", str(tmp_path / "_MEI00001111"),
                        raising=False)
    # As the packaged watcher's folders are: owned by SYSTEM. The test below
    # uses the real owner.
    monkeypatch.setattr(service.winpaths, "file_owner_sid", lambda path: "S-1-5-18")
    return tmp_path


@pytest.mark.skipif(not WINDOWS, reason="Windows file owners")
def test_a_folder_a_user_made_is_never_swept(temp_root, monkeypatch):
    """Any user may create folders in C:\\Windows\\Temp (measured), name them
    _MEI..., and forge the marker. SYSTEM deleting a folder the user owns let
    the user swap a subfolder for a junction mid-delete, and SYSTEM deleted
    wherever it led. Only SYSTEM- or Administrators-owned folders are swept."""
    monkeypatch.undo()                        # the real owner: this user
    monkeypatch.setattr(service.sys, "platform", "win32")
    forged = unpacked(temp_root, "_MEI0000f00d1")
    stale = temp_root / "_MEI0000f00d2-stale"   # used to be deleted unchecked
    (stale / "lib").mkdir(parents=True)
    if service.winpaths.file_owner_sid(str(forged)) in service._ADMIN_OWNERS:
        pytest.skip("run elevated: these folders are an administrator's")
    assert service.sweep_unpacked([str(temp_root)]) == []
    assert forged.exists() and stale.exists()


def test_a_leftover_unpack_folder_is_deleted(temp_root):
    """Every stop of the packaged watcher used to leave about 30 MB in the
    SYSTEM temp folder. The names are hex in PyInstaller 6."""
    left = unpacked(temp_root, "_MEI000065ec2")
    assert service.sweep_unpacked([str(temp_root)]) == [str(left)]
    assert not left.exists() and not (temp_root / "_MEI000065ec2-stale").exists()


def test_only_minersentrys_own_folders_are_swept(temp_root):
    other = unpacked(temp_root, "_MEI0000abcd1", marker=False)   # another program's
    named = temp_root / "NotMEI"
    named.mkdir()
    assert service.sweep_unpacked([str(temp_root)]) == []
    assert other.exists() and named.exists()


def test_this_processes_own_folder_and_a_fresh_one_are_kept(temp_root):
    ours = unpacked(temp_root, "_MEI00001111")
    fresh = unpacked(temp_root, "_MEI00002222", age=0)          # still unpacking
    assert service.sweep_unpacked([str(temp_root)]) == []
    assert ours.exists() and fresh.exists()


@pytest.mark.skipif(not WINDOWS, reason="Windows file locking")
def test_a_folder_in_use_is_kept(temp_root):
    """Windows won't rename a folder while a file in it is open, which is
    how a running copy's folder is told apart from a leftover."""
    busy = unpacked(temp_root, "_MEI00003333")
    with open(busy / "python313.dll", "rb"):
        assert service.sweep_unpacked([str(temp_root)]) == []
    assert busy.exists()


def test_a_half_deleted_folder_from_an_earlier_sweep_is_finished(temp_root):
    half = temp_root / "_MEI00004444-stale"
    (half / "lib").mkdir(parents=True)
    assert service.sweep_unpacked([str(temp_root)]) == [str(half)]
    assert not half.exists()


@pytest.mark.skipif(not WINDOWS, reason="Windows junctions")
def test_a_junction_is_never_followed(temp_root, tmp_path_factory):
    import subprocess
    target = tmp_path_factory.mktemp("precious")
    (target / "minersentry").mkdir()
    (target / "minersentry" / "BUNDLE").write_text("x")
    (target / "keep.txt").write_text("keep")
    link = temp_root / "_MEI00005555"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                   check=True, capture_output=True)
    service.sweep_unpacked([str(temp_root)], min_age=0)
    assert (target / "keep.txt").exists()


def test_the_bundle_carries_the_marker():
    """The sweep only recognises folders the spec marks."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert os.path.isfile(os.path.join(here, "minersentry", "BUNDLE"))
    with open(os.path.join(here, "MinerSentry.spec"), encoding="utf-8") as f:
        assert "('minersentry/BUNDLE', 'minersentry')" in f.read()


def test_sweeping_is_windows_only(monkeypatch):
    monkeypatch.setattr(service.sys, "platform", "linux")
    assert service.sweep_unpacked(["/tmp"]) == []


def test_a_folder_from_before_the_marker_is_recognised(temp_root):
    """Builds before 1.0.4 have no marker: psutil's sources unpacked beside
    Tk identify them."""
    old = unpacked(temp_root, "_MEI00006666", marker=False)
    (old / "psutil").mkdir()
    (old / "psutil" / "__init__.py").write_text("")
    (old / "_tkinter.pyd").write_bytes(b"x")
    os.utime(old, (time.time() - 3600,) * 2)
    assert service.sweep_unpacked([str(temp_root)]) == [str(old)]


# == stopping the watcher cleanly ==============================================
def test_only_administrators_and_system_may_ask_the_watcher_to_stop():
    sddl = service.STOP_EVENT_SDDL
    assert sddl.startswith("D:P")
    aces = sddl[3:].strip("()").split(")(")
    assert {a.split(";")[-1] for a in aces} == {"SY", "BA"}
    assert service.STOP_EVENT.startswith("Global\\")       # needs a privilege to create


@pytest.mark.skipif(not WINDOWS, reason="Windows events")
def test_a_stop_request_ends_the_watcher_like_ctrl_c(monkeypatch):
    """Asked to stop, the watcher exits on its own, so the packaged program
    deletes the folder it unpacked into. Killed, it couldn't."""
    monkeypatch.setattr(service, "STOP_EVENT", f"Local\\MinerSentryTest{os.getpid()}")
    # The real event admits only SYSTEM and Administrators; this test isn't either.
    monkeypatch.setattr(service, "STOP_EVENT_SDDL", service.STOP_EVENT_SDDL + "(A;;GA;;;OW)")
    exits = []
    monkeypatch.setattr(service.os, "_exit", lambda code: exits.append(code))
    assert service.listen_for_stop(grace=0.2)
    with pytest.raises(KeyboardInterrupt):
        assert service._ask_watcher_to_stop()
        for _ in range(100):
            time.sleep(0.05)
    for _ in range(100):
        if exits:
            break
        time.sleep(0.05)
    assert exits == [0]                    # and leaves anyway if it hangs


def test_nothing_to_ask_when_no_watcher_listens(monkeypatch):
    monkeypatch.setattr(service, "STOP_EVENT", f"Local\\MinerSentryNobody{os.getpid()}")
    assert service._ask_watcher_to_stop() is False


def test_a_stop_request_is_windows_only(monkeypatch):
    monkeypatch.setattr(service.sys, "platform", "linux")
    assert service.listen_for_stop() is False and service._ask_watcher_to_stop() is False


def test_stopping_asks_first_and_kills_only_what_stays(monkeypatch):
    """A watcher that exits when asked is never killed; the task is
    disabled before anything else so the repeat can't restart it."""
    order = []
    running = [[FakeProc(1), FakeProc(2)]]
    monkeypatch.setattr(service, "_schtasks", lambda *a, **k: order.append(a[0]))
    monkeypatch.setattr(service, "_processes_running", lambda path: running[0])

    def ask():
        order.append("ask")
        running[0] = []
        return True
    monkeypatch.setattr(service, "_ask_watcher_to_stop", ask)
    monkeypatch.setattr(service, "sweep_unpacked", lambda *a, **k: order.append("sweep") or [])
    service._stop_watcher(EXE, wait=1)
    assert order == ["/change", "ask", "/end", "sweep"]


# == the stop event can't be planted ==========================================
@pytest.mark.skipif(sys.platform != "win32", reason="Windows named events")
def test_a_stop_event_made_first_by_a_user_is_not_listened_to(monkeypatch):
    """Any user may create objects in Global\\ (measured unelevated). An event
    that already exists comes back with its creator's DACL, so one planted
    before the watcher started let that user stop it whenever the task
    restarted it. Only one SYSTEM created is listened to."""
    import ctypes
    import uuid
    from ctypes import wintypes
    name = f"Local\\MinerSentryTest-{uuid.uuid4()}"
    monkeypatch.setattr(service, "STOP_EVENT", name)
    monkeypatch.setattr(service, "stop_event_squatter", None)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateEventW.restype = wintypes.HANDLE
    k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    planted = k32.CreateEventW(None, True, False, name)     # the attacker's
    assert planted
    try:
        assert service.listen_for_stop() is False
        assert service.stop_event_squatter not in (None, service.SYSTEM_SID)
    finally:
        k32.CloseHandle(planted)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows named events")
def test_an_owner_is_read_from_a_kernel_object():
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateEventW.restype = wintypes.HANDLE
    k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    import uuid
    # Named: an unnamed object has no security descriptor to read.
    h = k32.CreateEventW(None, True, False, f"Local\\MinerSentryOwner-{uuid.uuid4()}")
    try:
        owner = service.kernel_object_owner(h)
        assert owner and owner.startswith("S-1-5-")
    finally:
        k32.CloseHandle(h)
