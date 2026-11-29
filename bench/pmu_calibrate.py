r"""Measure the `perf` signal's counters for RandomX and a benign set (#19).

Run elevated on Windows (the ETW kernel trace needs Administrator), or on
Linux with perf_event_paranoid <= 2. Prints a table and writes JSON.

RandomX itself comes from its reference implementation, which you build:

    git clone --branch v1.2.3 https://github.com/tevador/RandomX
    (build randomx-benchmark with CMake, or with GCC as bench/pmu_calibration.md shows)
    python bench/pmu_calibrate.py --randomx-benchmark path/to/randomx-benchmark

randomx-benchmark hashes local nonces with a fixed seed: no pool, no wallet,
no network. It is the algorithm, not a miner. Without it, only the benign set
is measured.

The benign workloads need numpy. Each allocates at most 256 MiB.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from minersentry import pmu  # noqa: E402
from minersentry.config import Config  # noqa: E402

BENIGN = {
    "random gather over 256 MiB": "import numpy as np\na=np.ones(1<<25,dtype=np.int64)\nidx=np.random.randint(0,a.size,1<<20)\nwhile True:\n    idx=(idx*1103515245+12345)%a.size\n    a[idx].sum()\n",
    "streaming sum over 256 MiB": "import numpy as np\na=np.ones(1<<25,dtype=np.int64)\nwhile True:\n    a.sum()\n",
    "matrix multiply": "import numpy as np\na=np.random.rand(256,256)\nwhile True:\n    a=(a@a)/256.0\n",
    "SHA-256": "import hashlib,os\nb=os.urandom(1<<24)\nwhile True:\n    hashlib.sha256(b).digest()\n",
    "lzma compress": "import lzma,os\nb=(os.urandom(1<<16)*64)\nwhile True:\n    lzma.compress(b, preset=1)\n",
    "zlib compress": "import zlib,os\nb=bytes(range(256))*4096+os.urandom(1<<20)\nwhile True:\n    zlib.compress(b, 6)\n",
    "numpy sort": "import numpy as np\nwhile True:\n    np.sort(np.random.rand(1<<22))\n",
    "JSON parsing in Python": "import json\ns=json.dumps([{'a':i,'b':[str(i)]*5} for i in range(20000)])\nwhile True:\n    json.loads(s)\n",
}

RANDOMX = [
    ("RandomX fast mode, 1 thread", ["--mine", "--jit", "--init", "8", "--threads", "1"], None),
    ("RandomX fast mode, 4 threads", ["--mine", "--jit", "--init", "8", "--threads", "4"], None),
    ("RandomX fast mode, throttled to 25%", ["--mine", "--jit", "--init", "8", "--threads", "1"], 0.25),
    ("RandomX light mode, 1 thread", ["--verify", "--jit", "--threads", "1"], None),
]


def sample(pids, seconds):
    """{pid: counts} for `pids` over `seconds`, from this platform's backend."""
    if sys.platform == "win32":
        from minersentry import etwpmc
        s = etwpmc.sample(lambda: etwpmc.thread_map(pids), seconds)
        if s.error:
            raise SystemExit(f"ETW: {s.error}")
        return s.counts
    from minersentry import perfcounters
    if not perfcounters.available():
        raise SystemExit("perf_event_open is not available (perf_event_paranoid?)")
    return {pid: c for pid in pids
            if (c := perfcounters.sample_counts(pid, seconds)) is not None}


def throttle(pid, duty, stop):
    import psutil
    proc = psutil.Process(pid)
    while not stop.is_set():
        time.sleep(0.1 * duty)
        proc.suspend()
        time.sleep(0.1 * (1 - duty))
        proc.resume()
    proc.resume()


def start_randomx(path, args):
    p = subprocess.Popen([path, *args, "--nonces", "100000000"], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    deadline = time.time() + 180
    while time.time() < deadline:
        line = p.stdout.readline()
        if not line or "Running benchmark" in line:
            break
    threading.Thread(target=p.stdout.read, daemon=True).start()
    time.sleep(2)
    return p


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--randomx-benchmark", metavar="PATH",
                    help="the randomx-benchmark you built from tevador/RandomX")
    ap.add_argument("--seconds", type=float, default=2.0)
    ap.add_argument("--json", metavar="FILE", help="also write the raw counts here")
    args = ap.parse_args()
    cfg = Config()
    rows: dict[str, dict | None] = {}

    if args.randomx_benchmark:
        for label, rx_args, duty in RANDOMX:
            p = start_randomx(args.randomx_benchmark, rx_args)
            stop = threading.Event()
            t = None
            if duty:
                t = threading.Thread(target=throttle, args=(p.pid, duty, stop), daemon=True)
                t.start()
                time.sleep(1)
            try:
                rows[label] = sample([p.pid], args.seconds).get(p.pid)
            finally:
                stop.set()
                if t:
                    t.join(timeout=2)
                p.kill()
                p.wait(timeout=10)
            time.sleep(2)

    procs = {k: subprocess.Popen([sys.executable, "-c", code]) for k, code in BENIGN.items()}
    try:
        time.sleep(6)
        counts = sample([p.pid for p in procs.values()], args.seconds)
        for label, p in procs.items():
            rows[label] = counts.get(p.pid)
    finally:
        for p in procs.values():
            p.kill()

    print(f"{'workload':40} {'branches/1k':>11} {'L3 refs/1k':>10} {'L3 hit':>7} {'IPC':>5}  verdict")
    for label, c in rows.items():
        shape = pmu.classify(c, cfg)
        if shape is None:
            print(f"{label:40} {'(no data)':>11}")
            continue
        print(f"{label:40} {shape.branches_per_ki:11.1f} {shape.llc_refs_per_ki:10.1f} "
              f"{shape.llc_hit * 100:6.0f}% {shape.ipc:5.2f}  {shape.kind or '-'}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
