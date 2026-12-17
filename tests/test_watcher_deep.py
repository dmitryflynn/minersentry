"""The watcher's memory scans run beside its light passes, not in them.

Inline, one deep pass over a few busy browsers took 30 to 90 s on a real
machine. The light passes waited behind it, and a newly started miner (the
benign samples/fake_miner.py) was convicted after about three minutes. The
window has always scanned on a thread; the watcher now does too, and looks
at a newly busy process without waiting for the 45 s timer.
"""
from minersentry import service
from minersentry.config import Config
from minersentry.engine import Engine


# == what each sweep covers ====================================================
def test_the_first_sweep_is_immediate_and_covers_everything():
    pick, due = service.deep_targets([10, 20, 30], set(), now=100.0, next_deep=0.0,
                                     interval=45.0)
    assert pick == [10, 20, 30] and due == 145.0


def test_between_sweeps_only_never_scanned_targets_are_looked_at():
    pick, due = service.deep_targets([10, 20, 30], {10, 30}, now=110.0, next_deep=145.0,
                                     interval=45.0)
    assert pick == [20] and due == 145.0


def test_nothing_new_means_no_sweep_until_the_timer():
    pick, due = service.deep_targets([10, 20], {10, 20}, now=110.0, next_deep=145.0,
                                     interval=45.0)
    assert pick == [] and due == 145.0


def test_every_target_is_scanned_again_when_the_timer_comes_round():
    """Memory changes: a miner can load its strings after the first look."""
    pick, due = service.deep_targets([10, 20], {10, 20}, now=150.0, next_deep=145.0,
                                     interval=45.0)
    assert pick == [10, 20] and due == 195.0


def test_a_process_due_its_first_whole_read_is_swept_again_at_once():
    """Swept before its CPU history said it was busy, it was only sampled."""
    pick, due = service.deep_targets([10, 20, 30], {10, 20, 30}, now=110.0,
                                     next_deep=145.0, interval=45.0, eager=[20])
    assert pick == [20] and due == 145.0


# == the loop =================================================================
class FakeEngine:
    def __init__(self):
        self._deep_targets = [41, 42]
        self.inline = []
        self.swept = []
        self.transient = []

    def scan_once(self, deep=False):
        self.inline.append(deep)
        return []

    def deep_sweep(self, pids):
        self.swept.append(list(pids))
        return []

    def close(self):
        pass

    def wants_whole_read(self, pid):
        return False

    def __getattr__(self, name):          # start_* helpers
        return lambda *a, **k: None


def quiet_config():
    return Config(persistence_enabled=False, tamper_check_interval=0,
                  pool_intel_enabled=False, gpu_enabled=False)


def test_a_single_pass_still_scans_memory_inline(monkeypatch, tmp_path):
    eng = FakeEngine()
    monkeypatch.setattr(service, "Engine", lambda **k: eng)
    service.run(cfg=quiet_config(), once=True, alert=False,
                audit=service.AuditLog(path=str(tmp_path / "a.log")))
    assert eng.inline == [True]


def test_the_running_watcher_never_scans_memory_inline(monkeypatch, tmp_path):
    eng = FakeEngine()
    monkeypatch.setattr(service, "Engine", lambda **k: eng)
    passes = []

    def sleep(_seconds):
        passes.append(1)
        if len(passes) >= 3:
            raise KeyboardInterrupt
    monkeypatch.setattr(service.time, "sleep", sleep)
    try:
        service.run(cfg=quiet_config(), alert=False,
                    audit=service.AuditLog(path=str(tmp_path / "a.log")))
    except KeyboardInterrupt:
        pass
    for t in __import__("threading").enumerate():
        if t.name == "deep-sweep":
            t.join(5)
    assert eng.inline and not any(eng.inline)      # light passes only
    assert eng.swept and eng.swept[0] == [41, 42]  # memory went to the thread


def test_a_failed_sweep_is_logged_not_raised(tmp_path):
    class Boom:
        def deep_sweep(self, pids):
            raise RuntimeError("no")
    seen = []
    log = service.AuditLog(path=str(tmp_path / "a.log"), on_event=seen.append)
    service._sweep(Boom(), [1], log)
    assert seen == ["deep scan error: RuntimeError: no"]


# == which goes first =========================================================
def test_a_process_never_scanned_goes_before_one_already_scanned():
    eng = Engine(cfg=Config(pool_intel_enabled=False, gpu_enabled=False))
    try:
        eng.top_cpu_pids = lambda limit=None: [101, 102, 103]
        eng._mem_cache = {101: object(), 102: object()}
        assert eng.deep_scan_targets()[0] == 103
    finally:
        eng.close()


# == a failed pass ============================================================
def test_a_failed_pass_does_not_repeat_alerts(monkeypatch, tmp_path):
    """A pass that raises saw no processes; it must not read as "everything
    exited". It used to, and the next pass alerted on the same miner again."""
    from types import SimpleNamespace
    miner = SimpleNamespace(pid=77, name="x.exe", verdict="Likely Miner", score=90,
                            signal_summary="cpu=92, memory=100")

    class Flaky(FakeEngine):
        n = 0

        def scan_once(self, deep=False):
            self.n += 1
            if self.n == 2:
                raise OSError("transient")
            return [miner]
    eng = Flaky()
    monkeypatch.setattr(service, "Engine", lambda **k: eng)
    passes = []

    def sleep(_seconds):
        passes.append(1)
        if len(passes) >= 3:
            raise KeyboardInterrupt
    monkeypatch.setattr(service.time, "sleep", sleep)
    alerts = []
    monkeypatch.setattr(service, "notify", lambda title, body, cfg: alerts.append(title))
    try:
        service.run(cfg=quiet_config(), alert=True,
                    audit=service.AuditLog(path=str(tmp_path / "a.log")))
    except KeyboardInterrupt:
        pass
    assert eng.n == 3 and alerts == ["MinerSentry: Likely Miner"]
