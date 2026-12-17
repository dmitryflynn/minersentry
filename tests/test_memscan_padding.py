"""A busy untrusted process is read whole, so padding can't hide its strings.

Processes over mem_full_scan_max_bytes (128 MiB) were sampled. A benign
target that committed 400 MiB in one buffer and wrote the fake miner's
strings 37% into it scored Clean 30 (only generic constants were seen); the
same target at 100 MiB was read whole and scored Likely Miner 82. A busy
process from an untrusted folder is now read whole up to the busy-tab limit
(768 MiB), at most once per mem_whole_reread_interval: with the change the
400 MiB target scored 82 with the strings at 37% and at 62%.
"""
from minersentry import engine as engine_mod
from minersentry.config import Config
from minersentry.engine import Engine

MiB = 1024 * 1024
UNTRUSTED = r"C:\Users\x\AppData\Local\Temp\updater.exe"
TRUSTED = r"C:\Windows\System32\svchost.exe"


def make(monkeypatch, exe, busy=True, private=400 * MiB, renderer=False):
    eng = Engine(cfg=Config(pool_intel_enabled=False, gpu_enabled=False))
    eng._meta[1234] = ("updater.exe", exe, "user", False)
    if renderer:
        eng._renderers.add(1234)
    monkeypatch.setattr(eng, "_holds_a_core", lambda pid: busy)
    monkeypatch.setattr(eng, "_proc_private", lambda pid: private)
    monkeypatch.setattr(eng, "_live_ctime", lambda pid: None)
    # Which folders are trusted differs by platform; the rule under test
    # doesn't.
    monkeypatch.setattr(engine_mod.trust, "in_trusted_dir",
                        lambda path, dirs: path == TRUSTED)
    budgets = []

    def scan(pid, budget_bytes, max_region_read, **kw):
        budgets.append((budget_bytes, max_region_read))
        return engine_mod.memscan.MemScanResult(pid=pid)
    monkeypatch.setattr(engine_mod.memscan, "scan_process", scan)
    return eng, budgets


def whole(budget):
    return budget[0] >= 400 * MiB and budget[1] >= 400 * MiB


def test_a_busy_padded_process_from_an_untrusted_folder_is_read_whole(monkeypatch):
    eng, budgets = make(monkeypatch, UNTRUSTED)
    try:
        eng.scan_memory(1234)
        assert whole(budgets[0])
    finally:
        eng.close()


def test_it_is_read_whole_once_per_interval_then_sampled(monkeypatch):
    """Editors and games under the profile match too; a full read of 400 MiB
    took 35 to 40 s, so it is not repeated every sweep."""
    eng, budgets = make(monkeypatch, UNTRUSTED)
    try:
        eng.scan_memory(1234)
        eng.scan_memory(1234)
        assert whole(budgets[0]) and not whole(budgets[1])
        ctime, when = eng._read_whole_at[1234]
        eng._read_whole_at[1234] = (ctime, when - eng.cfg.mem_whole_reread_interval)
        eng.scan_memory(1234)
        assert whole(budgets[2])
    finally:
        eng.close()


def test_an_idle_untrusted_process_is_still_sampled(monkeypatch):
    eng, budgets = make(monkeypatch, UNTRUSTED, busy=False)
    try:
        eng.scan_memory(1234)
        assert not whole(budgets[0])
    finally:
        eng.close()


def test_a_busy_process_from_a_system_folder_is_still_sampled(monkeypatch):
    eng, budgets = make(monkeypatch, TRUSTED)
    try:
        eng.scan_memory(1234)
        assert not whole(budgets[0])
    finally:
        eng.close()


def test_a_busy_browser_tab_is_read_whole_every_time(monkeypatch):
    eng, budgets = make(monkeypatch, TRUSTED, renderer=True)
    try:
        eng.scan_memory(1234)
        eng.scan_memory(1234)
        assert whole(budgets[0]) and whole(budgets[1])
    finally:
        eng.close()


def test_past_the_limit_it_is_sampled_again(monkeypatch):
    """768 MiB is the ceiling: past it a full read would take over a minute."""
    eng, budgets = make(monkeypatch, UNTRUSTED, private=2048 * MiB)
    try:
        eng.scan_memory(1234)
        assert budgets[0][0] < 2048 * MiB
    finally:
        eng.close()


def test_the_record_of_full_reads_stays_bounded(monkeypatch):
    eng, _ = make(monkeypatch, UNTRUSTED)
    try:
        old = eng.cfg.mem_whole_reread_interval + 1
        eng._read_whole_at = {p: (None, engine_mod.time.time() - old) for p in range(600)}
        eng._note_read_whole(1234)
        assert set(eng._read_whole_at) == {1234}
    finally:
        eng.close()


def test_a_reused_pid_does_not_inherit_the_wait(monkeypatch):
    """A new process that gets a PID read whole minutes ago is read whole."""
    eng, budgets = make(monkeypatch, UNTRUSTED)
    born = [1000.0]
    monkeypatch.setattr(eng, "_live_ctime", lambda pid: born[0])
    try:
        eng.scan_memory(1234)
        born[0] = 2000.0                    # the old process exited; PID reused
        eng.scan_memory(1234)
        assert whole(budgets[0]) and whole(budgets[1])
    finally:
        eng.close()


def test_the_watcher_is_told_which_processes_are_due_a_whole_read(monkeypatch):
    eng, budgets = make(monkeypatch, UNTRUSTED)
    try:
        assert eng.wants_whole_read(1234)
        eng.scan_memory(1234)
        assert not eng.wants_whole_read(1234)       # once, not every pass
        eng._renderers.add(1234)
        assert not eng.wants_whole_read(1234)       # tabs: every sweep anyway
    finally:
        eng.close()


def test_a_sample_after_a_whole_read_keeps_what_the_whole_read_found(monkeypatch):
    """Measured: Likely Miner at 90 s, Clean again at 102 s, when the next
    sweep's sample missed the strings the whole read had found."""
    eng, budgets = make(monkeypatch, UNTRUSTED)
    hit = engine_mod.memscan.MemHit(label="stratum pool URL scheme", weight=40,
                                    where="string")
    other = engine_mod.memscan.MemHit(label="XMRig miner identifier", weight=45,
                                      where="string")
    found = iter([[hit], [other], []])

    def scan(pid, budget_bytes, max_region_read, **kw):
        budgets.append((budget_bytes, max_region_read))
        return engine_mod.memscan.MemScanResult(pid=pid, scanned=True, hits=next(found))
    monkeypatch.setattr(engine_mod.memscan, "scan_process", scan)
    try:
        eng.scan_memory(1234)                               # whole: finds the URL
        r = eng.scan_memory(1234)                           # sampled: finds xmrig only
        assert not whole(budgets[1])
        assert {h.label for h in r.hits} == {hit.label, other.label}
        eng._forget_pid(1234)                               # exited: nothing carried
        assert eng.scan_memory(1234).hits == []
    finally:
        eng.close()
