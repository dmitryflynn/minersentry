"""Record docs/demo.gif: the real window catching the benign test target.

The target is samples/fake_miner.py (no mining, no network) run under a copy
of the Python interpreter named updater.exe, so the recording shows a renamed,
unsigned program convicted by what it does, not by what it is called.

Frames come from the window itself (PrintWindow), never the screen, so nothing
else on the desktop is recorded. The table is limited to the target and stock
Windows processes, and the user name and profile path are replaced, so the
recorder's own programs and folders stay out of a public file.

Needs Pillow. Windows only.
    python bench/record_demo.py
"""

from __future__ import annotations

import copy
import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from PIL import Image  # noqa: E402

from minersentry import gui  # noqa: E402

OUT = os.path.join(ROOT, "docs", "demo.gif")
FPS = 4                     # captured frames per second
SPEED = 2.5                 # playback speed-up
SHOWN = {"updater.exe", "dwm.exe", "explorer.exe", "svchost.exe", "System",
         "MsMpEng.exe", "csrss.exe", "audiodg.exe", "SearchHost.exe"}
PROFILE = os.path.expanduser("~")
USER = os.environ.get("USERNAME", "")


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
                ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD)]


def grab(widget) -> Image.Image:
    """The window's own pixels, whatever covers it."""
    u32, g32 = ctypes.windll.user32, ctypes.windll.gdi32
    u32.GetParent.restype = wintypes.HWND
    hwnd = u32.GetParent(widget.winfo_id()) or widget.winfo_id()
    rect = wintypes.RECT()
    u32.GetWindowRect(hwnd, ctypes.byref(rect))
    w, h = rect.right - rect.left, rect.bottom - rect.top
    hdc = u32.GetWindowDC(hwnd)
    mdc = g32.CreateCompatibleDC(hdc)
    bmp = g32.CreateCompatibleBitmap(hdc, w, h)
    g32.SelectObject(mdc, bmp)
    u32.PrintWindow(hwnd, mdc, 2)
    bih = BITMAPINFOHEADER(ctypes.sizeof(BITMAPINFOHEADER), w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
    buf = ctypes.create_string_buffer(w * h * 4)
    g32.GetDIBits(mdc, bmp, 0, h, buf, ctypes.byref(bih), 0)
    g32.DeleteObject(bmp)
    g32.DeleteDC(mdc)
    u32.ReleaseDC(hwnd, hdc)
    return Image.frombuffer("RGB", (w, h), buf, "raw", "BGRX", 0, 1)


def redact(text: str) -> str:
    if PROFILE:
        text = text.replace(PROFILE, "%USERPROFILE%")
    for name, stand_in in ((os.environ.get("USERDOMAIN", ""), "PC"),
                           (os.environ.get("COMPUTERNAME", ""), "PC"), (USER, "you")):
        if name:
            text = text.replace(name, stand_in)
    return text


def write_gif(folder: str, out: str) -> None:
    """Frames to a looping GIF at SPEED x, one shared palette, 960 px wide."""
    names = sorted(os.listdir(folder))
    images = []
    for name in names:
        im = Image.open(os.path.join(folder, name)).convert("RGB")
        images.append(im.resize((960, round(im.height * 960 / im.width)), Image.LANCZOS))
    palette = images[-1].quantize(colors=128, method=Image.Quantize.MEDIANCUT)
    frames = [im.quantize(palette=palette, dither=Image.Dither.NONE) for im in images]
    step = int(1000 / FPS / SPEED)
    durations = [step] * len(frames)
    durations[-1] = 3000            # rest on the verdict before looping
    frames[0].save(out, save_all=True, append_images=frames[1:], duration=durations,
                   loop=0, optimize=False, disposal=1)


def main() -> int:
    work = tempfile.mkdtemp(prefix="msentry_demo_")
    frames = os.path.join(work, "frames")
    os.makedirs(frames)
    target = os.path.join(work, "updater.exe")
    shutil.copy2(sys.executable, target)
    with open(target, "ab") as f:
        f.write(b"\x00")            # no valid signature, so no trust dampening
    miner = None

    root = gui.tk.Tk()
    app = gui.MinerSentryApp(root)
    root.geometry("1120x700+40+40")

    shown = app._shown
    app._shown = lambda r: r.name in SHOWN and shown(r)
    render = app._render

    def tidy_render(results, deep, dt):
        # Copies: the engine's own records keep their real paths, which
        # scoring reads.
        tidy = []
        for r in results:
            r = copy.copy(r)
            r.username = redact(r.username or "")
            r.exe = redact(r.exe or "")
            tidy.append(r)
        render(tidy, deep, dt)
    app._render = tidy_render
    app._log_transient = lambda: None
    add_event = app._add_event
    app._add_event = lambda line: add_event(redact(line)) if (
        line.startswith(("Deep", "update check", "probe")) or "updater.exe" in line) else None

    state = {"n": 0, "t0": time.monotonic(), "caught": None, "end": None}

    def tick():
        img = grab(root)
        img.save(os.path.join(frames, f"{state['n']:05d}.png"))
        state["n"] += 1
        now = time.monotonic() - state["t0"]
        nonlocal_miner = state.get("miner")
        if nonlocal_miner and state["caught"] is None:
            row = app.rows.get(nonlocal_miner.pid)
            if row and row.verdict == "Likely Miner":
                state["caught"] = now
                app.tree.selection_set(str(row.pid))
                app.tree.see(str(row.pid))
                app._show_detail(row.pid)
                state["end"] = now + 6
        if state["end"] and now >= state["end"] or now > 120:
            finish()
            return
        root.after(int(1000 / FPS), tick)

    def start_miner():
        p = subprocess.Popen([target, os.path.join(ROOT, "samples", "fake_miner.py")],
                             creationflags=subprocess.CREATE_NO_WINDOW)
        state["miner"] = p

    def finish():
        if state.get("miner"):
            state["miner"].kill()
        app.engine.close()
        root.destroy()

    root.after(3000, start_miner)
    root.after(9000, app.request_deep)
    root.after(500, tick)
    root.mainloop()

    if state["caught"] is None:
        print("The target was not convicted within two minutes; nothing written.")
        shutil.rmtree(work, ignore_errors=True)
        return 1
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    write_gif(frames, OUT)
    print(f"Convicted after {state['caught']:.0f}s; wrote {OUT} "
          f"({os.path.getsize(OUT) / 1e6:.1f} MB)")
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
