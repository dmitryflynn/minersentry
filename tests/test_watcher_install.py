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
                           results=results)


def verbs(calls):
    return [c["args"][1] for c in calls]


def test_install_stops_the_old_watcher_copies_registers_and_starts(fake_windows):
    ok, msg = service.install()
    assert ok, msg
    assert verbs(fake_windows.calls) == ["/end", "/create", "/run"]
    assert fake_windows.dest.read_bytes() == b"new program"
    created = fake_windows.calls[1]
    command = parsed(created["xml"]).findtext("t:Actions/t:Exec/t:Command", namespaces=NS)
    assert command == str(fake_windows.dest)
    assert "running now" in msg


def test_the_task_definition_is_written_where_only_admins_can_write(fake_windows):
    service.install()
    created = fake_windows.calls[1]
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
    assert "/run" not in verbs(fake_windows.calls)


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
    assert verbs(fake_windows.calls) == ["/end", "/delete"]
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
    assert "A;;FRFX;;;AU" in aces                 # users may only read it
