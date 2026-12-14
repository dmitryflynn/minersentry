"""Benign test target for the padding evasion (NOT a miner; mines nothing,
connects nowhere). It commits `--pad` MiB in one buffer, writes the same
marker strings samples/fake_miner.py uses at one offset deep inside it, and
holds a core. The markers are stored reversed in this file and written into
the buffer byte by byte, so no other copy of them exists in the process.

Usage: python samples/padded_target.py --pad 400 --at 0.37

Under 1.0.4 a 400 MiB pad scored Clean; reading busy untrusted processes in
full (engine._worth_reading_whole) makes it Likely Miner.
"""
import argparse
import hashlib
import time

# Reversed, so the real strings never exist as Python objects.
_REVERSED = [
    b"3333:dilavni.tset-ekaf.loop//:pct+mutarts",
    b"0/xr Xmodnar 0.12.6/girmx",
    b'}}"girmx":"tnega","TSET":"nigol"{:"smarap","nigol":"dohtem"{',
    b'}}"feebdaed":"di_boj"{:"smarap","timbus":"dohtem"{',
    b"lss.etanod rxtroppus thginotpyrc",
]

ap = argparse.ArgumentParser()
ap.add_argument("--pad", type=int, default=400, help="MiB committed in one buffer")
ap.add_argument("--at", type=float, default=0.37, help="where in it the markers go (0-1)")
args = ap.parse_args()

buf = bytearray(args.pad * 1024 * 1024)
for i in range(0, len(buf), 4096):          # commit every page
    buf[i] = 1
off = int(len(buf) * args.at)
for rev in _REVERSED:
    for _ in range(64):                      # resident, like the fake miner
        for i in range(len(rev)):
            buf[off + i] = rev[len(rev) - 1 - i]
        off += len(rev) + 1
print(f"padded_target: {args.pad} MiB, markers at {args.at:.2f}", flush=True)
acc = b"\0" * 32
while True:                                   # hold one core
    acc = hashlib.sha256(acc).digest()
    if acc[0] == 0:
        time.sleep(0)
