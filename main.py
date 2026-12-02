"""MinerSentry entry point, and the packaged exe's.

With no arguments this is the GUI. `--service` is how the scheduled task that
`minersentry-service --install` registers from the packaged exe starts it
again (see `service._run_target`), so it has to run the watcher: ignoring it
opened the GUI as SYSTEM at boot, and nothing watched.
"""
import os
import sys


def _ensure_streams() -> None:
    """A --windowed PyInstaller build has no console, so sys.stdout and
    sys.stderr are None and the first print raises."""
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))


# `MinerSentry.exe --service <command>`: the watcher's management commands.
# Before these, the packaged program could only RUN the watcher: every
# argument after --service was appended to --run, which argparse rejects
# alongside --install, so the exe had no way to install itself at all.
_SERVICE_COMMANDS = ("--install", "--uninstall", "--status")


def _show(title: str, text: str, error: bool = False) -> None:
    """Say something in a message box: the exe is built --windowed, so
    nothing printed would ever be seen."""
    print(text, file=sys.stderr if error else sys.stdout)
    if sys.platform == "win32" and getattr(sys, "frozen", False):
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, text, title, 0x10 if error else 0x40)


def _relaunch_elevated(args: list[str]) -> bool:
    """Ask UAC to run this same program with `args`, elevated."""
    import ctypes
    import subprocess
    if not getattr(sys, "frozen", False):
        args = [os.path.abspath(__file__), *args]     # python main.py ...
    params = subprocess.list2cmdline(args)
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params,
                                               None, 1) > 32


def _service_command(command: str, rest: list[str]) -> int:
    from minersentry import service
    from minersentry.quarantine import is_elevated
    if command == "--status":
        _show("MinerSentry", "Background watcher: " + service.status())
        return 0
    if command in ("--install", "--uninstall") and not is_elevated():
        if sys.platform == "win32" and _relaunch_elevated(["--service", command, *rest]):
            return 0
        _show("MinerSentry", "This needs Administrator.", error=True)
        return 1
    ok, message = service.install() if command == "--install" else service.uninstall()
    _show("MinerSentry", message, error=not ok)
    return 0 if ok else 1


def launch(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--service"]:
        _ensure_streams()
        rest = argv[1:]
        if rest[:1] and rest[0] in _SERVICE_COMMANDS:
            return _service_command(rest[0], rest[1:])
        from minersentry import service
        return service.main(["--run", *rest])
    from minersentry.gui import main
    main()
    return 0


if __name__ == "__main__":
    raise SystemExit(launch())
