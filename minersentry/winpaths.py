r"""Where Windows' own programs are, for launching them safely.

Every external tool MinerSentry starts used to be named bare: `schtasks`,
`powershell`, `netsh`. Windows resolves a bare name by looking in the
directory the APPLICATION was loaded from, then the current directory, and
only then System32. MinerSentry is run elevated (to see other users'
processes) and as SYSTEM (the watcher), often straight from a download
folder. A `schtasks.exe` dropped next to MinerSentry.exe by anything running
as the user was therefore run with Administrator or SYSTEM rights.

So the tools are named by full path. System32 comes from
GetSystemDirectoryW, not from %SystemRoot%: like %ProgramFiles% (#101), the
environment can be overridden per user, and with it every path built on it.
"""

from __future__ import annotations

import ctypes
import os
import sys
import tempfile

IS_WINDOWS = sys.platform == "win32"

_FALLBACK_SYSTEM32 = r"C:\Windows\System32"


def _api_dir(func_name: str, fallback: str) -> str:
    if not IS_WINDOWS:
        return fallback
    try:
        func = getattr(ctypes.windll.kernel32, func_name)
        buf = ctypes.create_unicode_buffer(260)
        n = func(buf, len(buf))
        if 0 < n < len(buf):
            return buf.value
    except (AttributeError, OSError):
        pass
    return fallback


def system32() -> str:
    """System32, from the API rather than the environment."""
    return _api_dir("GetSystemDirectoryW", _FALLBACK_SYSTEM32)


def windows_dir() -> str:
    """The Windows directory, from the API rather than the environment."""
    return _api_dir("GetSystemWindowsDirectoryW", os.path.dirname(_FALLBACK_SYSTEM32))


# Where each tool lives under System32. PowerShell is not at the top level.
_IN_SYSTEM32 = {
    "powershell": os.path.join("WindowsPowerShell", "v1.0", "powershell.exe"),
}


def tool(name: str) -> str:
    """A full path for one of Windows' own tools; the bare name elsewhere.

    On Windows a tool that is not where it should be comes back as that
    full, missing path rather than the bare name: launching it then fails
    with FileNotFoundError, which every caller already treats as "not
    available", instead of searching the application's own folder.
    """
    if not IS_WINDOWS:
        return name
    if name == "nvidia-smi":
        return nvidia_smi()
    rel = _IN_SYSTEM32.get(name, name + ".exe")
    return os.path.join(system32(), rel)


def nvidia_smi() -> str:
    """nvidia-smi: System32 on current (DCH) drivers, NVSMI on older ones."""
    if not IS_WINDOWS:
        return "nvidia-smi"
    from .config import program_files
    candidates = [os.path.join(system32(), "nvidia-smi.exe"),
                  os.path.join(program_files(), "NVIDIA Corporation", "NVSMI",
                               "nvidia-smi.exe")]
    return next((c for c in candidates if os.path.isfile(c)), candidates[0])


def private_temp_dir() -> str:
    """A folder for temporary files a privileged step will read back.

    The user's %TEMP% is writable by anything running as the user. An
    elevated process that wrote a task definition or a program there and then
    had schtasks read it, or ran it, could be handed something else in
    between. Elevated, this is a folder under Program Files instead, which
    only an administrator can write to. Unelevated, the user's temp is fine:
    whatever is swapped in runs with the same rights its writer already had.
    """
    from .quarantine import is_elevated
    if not (IS_WINDOWS and is_elevated()):
        return tempfile.gettempdir()
    from .config import program_files
    path = os.path.join(program_files(), "MinerSentry", "tmp")
    os.makedirs(path, exist_ok=True)
    return path
