r"""What MinerSentry runs, and from where, when it runs with privileges.

Three ways a process running as the user could get code run as
Administrator or SYSTEM, all closed here:

- **Tools named bare.** Windows looks for a bare `schtasks` in the
  application's own folder before System32. MinerSentry.exe is usually run
  from Downloads, so a `schtasks.exe` dropped beside it ran elevated.
- **The watcher installed from a user-writable file.** `--install` registered
  a SYSTEM task for whatever MinerSentry was started from, so replacing that
  file gave SYSTEM at the next boot.
- **Temporary files a privileged step reads back.** A task definition in the
  user's %TEMP% could be swapped before schtasks read it; a probe decoy copied
  there could be swapped before it was run.
"""

import os
import sys

import pytest

from minersentry import service, winpaths

WINDOWS = sys.platform == "win32"


# == tools by full path =====================================================
@pytest.mark.skipif(not WINDOWS, reason="Windows tool paths")
@pytest.mark.parametrize("name", ["schtasks", "powershell", "netsh", "icacls",
                                  "msg", "typeperf"])
def test_windows_tools_are_named_by_full_system32_path(name):
    path = winpaths.tool(name)
    assert os.path.isabs(path)
    assert os.path.normcase(path).startswith(os.path.normcase(winpaths.system32()))


@pytest.mark.skipif(not WINDOWS, reason="Windows tool paths")
def test_a_user_level_systemroot_does_not_move_system32(monkeypatch, tmp_path):
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    monkeypatch.setenv("windir", str(tmp_path))
    assert not winpaths.system32().lower().startswith(str(tmp_path).lower())
    assert not winpaths.tool("schtasks").lower().startswith(str(tmp_path).lower())


@pytest.mark.skipif(not WINDOWS, reason="Windows tool paths")
def test_a_missing_tool_stays_a_full_path_rather_than_a_bare_name(monkeypatch, tmp_path):
    """A bare name would be searched for next to the program again."""
    monkeypatch.setattr(winpaths, "system32", lambda: str(tmp_path))
    assert winpaths.tool("schtasks") == os.path.join(str(tmp_path), "schtasks.exe")


def test_other_platforms_keep_bare_names():
    if WINDOWS:
        pytest.skip("Windows")
    assert winpaths.tool("schtasks") == "schtasks"


def test_no_module_launches_a_windows_tool_by_bare_name():
    """So the planting hole cannot come back one call site at a time."""
    import re
    import minersentry
    root = os.path.dirname(minersentry.__file__)
    bare = re.compile(r"""\[\s*["'](schtasks|powershell|netsh|icacls|msg|typeperf|"""
                      r"""nvidia-smi|reg|sc|wmic|cmd)["']\s*,""")
    offenders = []
    for name in os.listdir(root):
        if name.endswith(".py"):
            with open(os.path.join(root, name), encoding="utf-8") as f:
                for i, line in enumerate(f, 1):
                    if bare.search(line):
                        offenders.append(f"{name}:{i}")
    assert offenders == []


# == where the watcher is installed from ====================================
@pytest.mark.skipif(not WINDOWS, reason="Windows install")
def test_a_source_install_from_a_user_folder_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python.exe"))
    assert "users can write to" in service.unsafe_install_reason()


@pytest.mark.skipif(not WINDOWS, reason="Windows install")
def test_a_source_install_under_program_files_is_allowed(monkeypatch, tmp_path):
    from minersentry import config
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setattr(config, "program_files", lambda: str(tmp_path))
    monkeypatch.setattr(sys, "executable", str(tmp_path / "Python" / "python.exe"))
    monkeypatch.setattr(service, "__file__",
                        str(tmp_path / "Python" / "Lib" / "minersentry" / "service.py"))
    assert service.unsafe_install_reason() == ""


@pytest.mark.skipif(not WINDOWS, reason="Windows install")
def test_an_unsafe_install_never_reaches_schtasks(monkeypatch, tmp_path):
    monkeypatch.setattr(service, "is_elevated", lambda: True)
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python.exe"))
    ran = []
    monkeypatch.setattr(service.subprocess, "run", lambda *a, **k: ran.append(a))
    ok, msg = service.install()
    assert not ok and "users can write to" in msg and ran == []


@pytest.mark.skipif(not WINDOWS, reason="Windows install")
def test_the_packaged_exe_installs_a_copy_under_program_files(monkeypatch, tmp_path):
    from types import SimpleNamespace
    download = tmp_path / "Downloads" / "MinerSentry.exe"
    download.parent.mkdir()
    download.write_bytes(b"program")
    dest = tmp_path / "Program Files" / "MinerSentry" / "MinerSentry.exe"
    monkeypatch.setattr(service, "is_elevated", lambda: True)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(download))
    monkeypatch.setattr(service, "installed_exe_path", lambda: str(dest))
    ran = []
    monkeypatch.setattr(service.subprocess, "run",
                        lambda args, **k: ran.append(args) or SimpleNamespace(returncode=0))
    ok, msg = service.install()
    assert ok, msg
    assert dest.read_bytes() == b"program"
    target = ran[0][ran[0].index("/tr") + 1]
    assert str(dest) in target and str(download) not in target
    assert target.endswith("--service")


@pytest.mark.skipif(WINDOWS, reason="POSIX ownership")
def test_posix_paths_must_be_root_only(tmp_path):
    assert service.posix_path_is_root_only("/") == ""
    if os.geteuid() != 0:
        assert "not owned by root" in service.posix_path_is_root_only(str(tmp_path))


# == the PMU lock ===========================================================
@pytest.mark.skipif(not WINDOWS, reason="a Windows mutex")
def test_only_one_counter_sampler_runs_at_a_time():
    """The SYSTEM watcher and an elevated GUI used to stop each other's
    trace: each window starts by stopping a session of the same name."""
    import threading
    from minersentry import etwpmc
    first = etwpmc._MachineLock()
    assert first.acquire()
    seen = {}

    def other():
        lock = etwpmc._MachineLock()
        seen["got"] = lock.acquire()
        lock.release()
    try:
        t = threading.Thread(target=other)
        t.start()
        t.join()
        assert seen["got"] is False
    finally:
        first.release()
    t = threading.Thread(target=other)
    t.start()
    t.join()
    assert seen["got"] is True


# == system folders inside registry values ==================================
@pytest.mark.skipif(not WINDOWS, reason="Windows environment")
def test_a_user_level_systemroot_does_not_redirect_expansion(monkeypatch, tmp_path):
    r"""`%SystemRoot%\x.exe` in a service or Run value is expanded with the
    machine's Windows folder, so the trust check looks at the file Windows
    would actually run."""
    from minersentry import persistence as P
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    monkeypatch.setenv("windir", str(tmp_path))
    expanded = P.expand_win_vars(r"%SystemRoot%\System32\x.exe")
    assert expanded.lower().startswith(winpaths.windows_dir().lower())
    assert str(tmp_path).lower() not in P.resolve_image_path(r"System32\drivers\x.sys").lower()


@pytest.mark.skipif(not WINDOWS, reason="Windows environment")
def test_the_userinit_default_comes_from_the_machine(monkeypatch, tmp_path):
    from minersentry import persistence as P
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    default = P.winlogon_default("Userinit")
    assert default.lower().startswith(winpaths.windows_dir().lower())
    assert P.is_winlogon_default(
        "Userinit", winpaths.windows_dir() + r"\system32\userinit.exe,")


def test_explicit_environments_are_left_alone():
    env = {"SystemRoot": r"D:\Win"}
    assert winpaths.machine_environ(env) == env
