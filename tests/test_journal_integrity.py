r"""An elevated session must never act on what a user-level process wrote.

The user's actions journal and quarantine folder are writable by anything
running as that user. Replayed by an unelevated MinerSentry that is harmless:
a record can do nothing its writer could not. Replayed with Administrator
rights it was not:

- a forged `remove_task` record with a SYSTEM principal became a SYSTEM task
  when an administrator ran `--autostart-undo`;
- a forged `block_ip` record made an administrator's block report "already
  blocked" and add no rule;
- a quarantined file swapped for an attacker-owned copy of the same bytes was
  renamed into Program Files with the attacker's permissions still on it;
- a user-owned folder swapped for a junction redirected a restore into System32.

An elevated session now keeps its journal and quarantine in an admin-only
folder and replays nothing else. Records are copied to the user's journal for
display only.
"""

import json
import os
import sys

import pytest

from minersentry import persistence as P
from minersentry import quarantine as Q


@pytest.fixture
def journal(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "user"))
    return tmp_path


def _elevated(monkeypatch, yes=True):
    monkeypatch.setattr(Q, "is_elevated", lambda: yes)


def _append_user(record):
    path = Q.user_journal_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


FORGED_TASK = {"ts": "2099-01-01T00:00:00+0000", "action": "remove_task",
               "task": "\\Updater", "kind": "scheduled-task",
               "xml": "<Task><Principals><Principal><UserId>S-1-5-18</UserId>"
                      "</Principal></Principals></Task>"}


# == where each session reads and writes ====================================
def test_an_elevated_session_uses_the_protected_folder(journal, monkeypatch,
                                                       _protected_dir_in_tmp):
    _elevated(monkeypatch)
    assert Q.journal_path().startswith(str(_protected_dir_in_tmp))
    assert Q.quarantine_dir().startswith(str(_protected_dir_in_tmp))
    _elevated(monkeypatch, False)
    assert Q.journal_path() == Q.user_journal_path()


def test_an_elevated_record_is_mirrored_for_display(journal, monkeypatch):
    _elevated(monkeypatch)
    Q.record_action("disable_service", service="X", previous_start=2)
    _elevated(monkeypatch, False)
    assert Q.history()[-1]["service"] == "X", "an unelevated window can show it"


def test_an_elevated_session_never_reads_the_user_journal(journal, monkeypatch):
    _append_user(FORGED_TASK)
    _elevated(monkeypatch)
    assert Q.history() == []
    assert P.removals() == []


def test_a_record_cannot_claim_to_be_protected(journal, monkeypatch):
    _append_user(dict(FORGED_TASK, **{Q._PROTECTED: True}))
    _elevated(monkeypatch, False)
    rec = Q.history()[-1]
    assert Q._PROTECTED not in rec
    _elevated(monkeypatch)
    assert Q.replay_refusal(rec), "a record from outside the protected journal"


# == replay policy ==========================================================
def test_an_elevated_undo_refuses_a_record_from_anywhere_else(journal, monkeypatch):
    _elevated(monkeypatch)
    ran = []
    monkeypatch.setattr(P.subprocess, "run", lambda *a, **k: ran.append(a))
    r = P.undo_removal(dict(FORGED_TASK))
    assert not r.ok and "Administrator" in r.message
    assert ran == [], "schtasks must never have been called"


def test_an_elevated_undo_replays_its_own_record(journal, monkeypatch):
    _elevated(monkeypatch)
    Q.record_action("disable_service", service="X", previous_start=2, kind="service")
    rec = Q.history()[-1]
    assert Q.replay_refusal(rec) == ""


def test_an_unelevated_undo_still_replays_the_user_journal(journal, monkeypatch):
    _elevated(monkeypatch, False)
    assert Q.replay_refusal(FORGED_TASK) == ""


def test_no_protected_folder_means_no_elevated_journal(journal, monkeypatch):
    _elevated(monkeypatch)
    monkeypatch.setattr(Q, "_lock_down", lambda p, folder=False: False)
    assert Q.journal_path() == "" and Q.quarantine_dir() == ""
    assert Q.history() == []
    f = journal / "x.exe"
    f.write_bytes(b"a")
    r = Q.quarantine_file(str(f))
    assert not r.ok and f.exists(), "refused, not quarantined somewhere unsafe"


# == firewall blocks ========================================================
def test_a_forged_block_record_does_not_stop_an_elevated_block(journal, monkeypatch):
    _append_user({"ts": "t", "action": "block_ip", "ip": "203.0.113.7"})
    _elevated(monkeypatch)
    ran = []
    monkeypatch.setattr(Q.subprocess, "run",
                        lambda args, **k: ran.append(args)
                        or type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    r = Q.block_ip("203.0.113.7")
    assert r.ok and "already" not in r.message
    assert ran, "the firewall rule must actually be added"


# == quarantine and restore =================================================
def _quarantine(journal, monkeypatch, name="svc.exe", data=b"original bytes",
                elevated=False):
    _elevated(monkeypatch, elevated)
    folder = journal / "work"
    folder.mkdir(exist_ok=True)
    f = folder / name
    f.write_bytes(data)
    assert Q.quarantine_file(str(f)).ok
    return f, Q.quarantined()[-1]["stored"]


def test_an_elevated_quarantine_copies_into_the_protected_folder(
        journal, monkeypatch, _protected_dir_in_tmp):
    original, stored = _quarantine(journal, monkeypatch, elevated=True)
    assert not original.exists()
    assert stored.startswith(str(_protected_dir_in_tmp))
    assert open(stored, "rb").read() == b"original bytes"


def test_a_quarantined_file_swapped_while_held_is_not_restored(journal, monkeypatch):
    original, stored = _quarantine(journal, monkeypatch)
    with open(stored, "wb") as f:
        f.write(b"planted payload")
    r = Q.restore_file(stored)
    assert not r.ok and "changed" in r.message
    assert not original.exists()


def test_an_unchanged_file_is_restored_as_a_new_file(journal, monkeypatch):
    original, stored = _quarantine(journal, monkeypatch)
    assert Q.restore_file(stored).ok
    assert original.read_bytes() == b"original bytes"
    assert not os.path.exists(stored)


def test_an_elevated_round_trip(journal, monkeypatch):
    original, stored = _quarantine(journal, monkeypatch, elevated=True)
    assert Q.restore_file(stored).ok
    assert original.read_bytes() == b"original bytes"


def _redirect(folder, target):
    """Replace `folder` with a junction (Windows) or symlink to `target`."""
    os.rename(folder, str(folder) + ".old")
    if sys.platform == "win32":
        import _winapi
        _winapi.CreateJunction(str(target), str(folder))
    else:
        os.symlink(str(target), str(folder))


def test_a_folder_swapped_for_a_junction_is_not_followed(journal, monkeypatch):
    original, stored = _quarantine(journal, monkeypatch)
    elsewhere = journal / "System32"
    elsewhere.mkdir()
    _redirect(original.parent, elsewhere)
    r = Q.restore_file(stored)
    assert not r.ok and "somewhere else" in r.message
    assert not (elsewhere / original.name).exists()
    assert os.path.exists(stored)


def test_a_file_outside_the_quarantine_folder_is_never_moved(journal, monkeypatch):
    _elevated(monkeypatch, False)
    victim = journal / "elsewhere" / "data.txt"
    victim.parent.mkdir()
    victim.write_text("mine")
    _append_user({"ts": "t", "action": "quarantine_file", "stored": str(victim),
                  "original": str(journal / "moved.txt")})
    r = Q.restore_file(str(victim))
    assert not r.ok and victim.exists()


def test_an_elevated_restore_ignores_the_user_journal(journal, monkeypatch):
    original, stored = _quarantine(journal, monkeypatch)       # unelevated
    _elevated(monkeypatch)
    r = Q.restore_file(stored)
    assert not r.ok and os.path.isfile(stored)


def test_two_files_of_the_same_name_in_one_second_both_survive(journal, monkeypatch):
    monkeypatch.setattr(Q.time, "strftime", lambda fmt, *a: "20990101-000000"
                        if "%Y%m%d" in fmt else "2099-01-01T00:00:00+0000")
    _elevated(monkeypatch, False)
    a = journal / "a" / "svc.exe"
    b = journal / "b" / "svc.exe"
    for f, data in ((a, b"first"), (b, b"second")):
        f.parent.mkdir()
        f.write_bytes(data)
        assert Q.quarantine_file(str(f)).ok
    held = Q.quarantined()
    assert len(held) == 2 and held[0]["stored"] != held[1]["stored"]
    assert sorted(open(h["stored"], "rb").read() for h in held) == [b"first", b"second"]


# == the protected folder itself ============================================
def test_the_protected_folder_is_locked_once_and_reused(journal, monkeypatch):
    locks = []
    monkeypatch.setattr(Q, "_lock_down", lambda p, folder=False: locks.append(folder) or True)
    _elevated(monkeypatch)
    Q.journal_path()
    Q.quarantine_dir()
    assert locks == [True], "locked as a folder, and only once"


def test_the_protected_folder_lives_under_program_files_from_hklm(monkeypatch):
    if not Q.IS_WINDOWS:
        pytest.skip("Windows location")
    monkeypatch.undo()                 # the real protected_dir, not the fixture's
    monkeypatch.setenv("ProgramFiles", r"C:\Users\Public\fake")
    assert "Public" not in Q.protected_dir()
    assert Q.protected_dir().lower().endswith(r"minersentry\state")
