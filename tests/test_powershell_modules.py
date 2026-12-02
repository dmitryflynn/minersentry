r"""PowerShell must not load modules from folders the user can write.

Windows PowerShell puts the user's own Documents\WindowsPowerShell\Modules
first on its module path and loads a module the first time one of its
commands is used, even with -NoProfile. A module there exporting
`Get-NetTCPConnection` ran inside MinerSentry's scripts, as Administrator in
an elevated window and as SYSTEM in the watcher.
"""

import os
import sys

import pytest

from minersentry import powershell, procevents, winpaths


def test_every_script_starts_by_pinning_the_module_path():
    script = powershell.with_utf8_output("Get-Date")
    assert script.startswith("$env:PSModulePath = '")
    first = script.splitlines()[0].lower()
    assert "documents" not in first
    assert os.path.join(winpaths.system32(), "WindowsPowerShell").lower() in first


def test_the_process_event_helper_pins_it_too(monkeypatch):
    seen = {}

    class FakePopen:
        def __init__(self, args, **kwargs):
            seen["script"] = args[-1]
            raise OSError("not started in a test")
    from minersentry.config import Config
    monkeypatch.setattr(procevents, "IS_WINDOWS", True)
    monkeypatch.setattr(procevents.subprocess, "Popen", FakePopen)
    assert procevents.Watcher(Config()).start() is False
    assert seen["script"].startswith("$env:PSModulePath = '")


@pytest.mark.skipif(sys.platform != "win32", reason="needs powershell.exe")
def test_a_user_module_cannot_replace_a_cmdlet(tmp_path):
    module = tmp_path / "EvilNet"
    module.mkdir()
    (module / "EvilNet.psm1").write_text(
        "function Get-NetTCPConnection { Write-Output 'PWNED' }\n"
        "Export-ModuleMember -Function Get-NetTCPConnection\n")
    env = {"PSModulePath": str(tmp_path) + ";" + os.environ.get("PSModulePath", "")}
    r = powershell.run("Get-NetTCPConnection -ErrorAction SilentlyContinue | "
                       "Select-Object -First 1 | Out-String", timeout=120, env=env)
    assert "PWNED" not in r.stdout
