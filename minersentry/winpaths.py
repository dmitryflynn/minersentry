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
import ntpath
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
    return _api_dir("GetSystemWindowsDirectoryW", ntpath.dirname(_FALLBACK_SYSTEM32))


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


def machine_environ(environ=None) -> dict:
    """The environment, with the variables that name system folders taken
    from the machine instead of the user.

    `%SystemRoot%`, `%windir%` and `%ProgramFiles%` can be overridden per
    user. Expanding a service's `%SystemRoot%\\x.exe` with the user's values
    pointed the trust check at a file Windows would never run. Elsewhere, and
    for an explicit `environ` (tests), the mapping is returned unchanged.
    """
    env = dict(os.environ if environ is None else environ)
    if environ is not None or not IS_WINDOWS:
        return env
    from .config import program_files
    machine = {"SystemRoot": windows_dir(), "windir": windows_dir(),
               "ProgramFiles": program_files()}
    for key in list(env):
        if key.lower() in {k.lower() for k in machine}:
            del env[key]
    env.update(machine)
    return env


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


# SYSTEM, Administrators, TrustedInstaller
ADMIN_OWNERS = ("S-1-5-18", "S-1-5-32-544",
                "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")


def file_owner_sid(path: str) -> str | None:
    """The owner of `path` as a SID string ("S-1-5-18"), or None if it cannot
    be read. Windows only."""
    if not IS_WINDOWS:
        return None
    from ctypes import wintypes
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION = 1, 0x1
    owner = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    rc = adv.GetNamedSecurityInfoW(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                                   ctypes.byref(owner), None, None, None,
                                   ctypes.byref(descriptor))
    if rc != 0:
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
        k32.LocalFree(descriptor)


# -- which file a process is running ------------------------------------------
# psutil's exe() is the path the process was STARTED from. Windows lets a
# running image be renamed, and that path then names whatever was put there
# afterwards: rename a running miner and drop a signed program in its place,
# and every check of "its" file (signature, folder) looked at the decoy.
# QueryFullProcessImageNameW follows the rename to the file actually running.
def image_path(pid: int) -> str:
    """The file `pid` is running now, or "" if Windows won't say. Windows only."""
    if not IS_WINDOWS or pid <= 0:
        return ""
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                               ctypes.POINTER(wintypes.DWORD)]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buf))
        if not k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return ""
        return buf.value
    finally:
        k32.CloseHandle(h)


class held_file:
    """Hold `path` open so it can't be renamed, replaced or written while
    held (read access, read-only sharing: measured, a rename then fails with
    a sharing violation). `bool(held)` says whether it is held. Windows only;
    elsewhere nothing is held."""

    def __init__(self, path: str):
        self.path = path
        self._h = None

    def __enter__(self):
        if IS_WINDOWS and self.path:
            from ctypes import wintypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateFileW.restype = wintypes.HANDLE
            k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                        wintypes.HANDLE]
            GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING = 0x80000000, 0x1, 3
            h = k32.CreateFileW(self.path, GENERIC_READ, FILE_SHARE_READ, None,
                                OPEN_EXISTING, 0, None)
            if h and h != wintypes.HANDLE(-1).value:
                self._h = h
        return self

    def __bool__(self) -> bool:
        return self._h is not None

    def __exit__(self, *exc):
        if self._h is not None:
            from ctypes import wintypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle(self._h)
            self._h = None
        return False
