# Changelog

What changed in each release, newest first. Security fixes link to their
advisory. Releases and downloads are on the
[releases page](https://github.com/dmitryflynn/minersentry/releases).

## Unreleased

- **The background watcher alerts sooner.** It memory-scanned inline, so its
  light passes waited behind a deep pass over busy browsers that took 30 to
  90 s. A newly started miner took up to about three minutes to be convicted.
  Memory scans now run on a thread, as they do in the window, and a process
  that has just become busy is scanned on the next pass without waiting for
  the 45 s timer. Against the benign test target: about 50 s every time,
  from 53 to 179 s before.
- **Padding no longer hides a busy miner's strings.** Processes over 128 MiB
  were sampled, so a miner could commit a few hundred MiB and bury its pool
  strings between the samples. A benign target padded to 400 MiB scored Clean.
  A process holding a core from outside the system and program folders is now
  read in full up to 768 MiB, at most once every 10 minutes; the same target
  scores Likely Miner. The false-positive corpus is still 0 of 10.
- **RandomX light mode no longer reads Clean.** Light mode skips the ~2 GiB
  dataset, and its counter shape matches plain SHA-256 hashing, so a
  light-mode miner with no strings, arguments or known pool scored Clean. It
  does keep a 256 MiB cache. That region alone proves nothing (a 256 MiB numpy
  array has the same size), but plain hashing doesn't hold one, and the
  light-mode shape next to it is now Suspicious: measured on the RandomX reference implementation at 1 and 2
  threads, throttled to 25%, and without the JIT, all 55. It stops there
  because a Monero node verifying blocks does the same. Miner strings or
  mining arguments next to the cache convict, even under the CPU floor. The
  false-positive corpus, run with counters live, is still 0 of 10; its two
  256 MiB numpy jobs have the region and stay Clean.

### Fixes from a test run of the watcher

- **A padded miner is read in full on its first sweep.** A process swept
  before its CPU history marked it busy was only sampled, then waited for the
  45 s timer; in a real run the padded test target took 126 s to convict. A
  process due its first full read is now swept again at once. Timed scan by
  scan, the target's full read began as soon as its CPU signal appeared
  (40 s) and it was convicted at 82 s; another run took 90 s, and one with
  test suites competing for the CPU took 132 s.
- **A conviction from a full read holds.** Full reads come at most every 10
  minutes and the sweeps between them sample. A sample that missed the
  strings replaced the result, so the padded target read Likely Miner at
  90 s, Clean at 102 s, and alerted again at the next full read. What a full
  read found now stays until the next one, for that process only.
- **No repeated alert after a failed pass.** A pass that raised left the
  list of processes already alerted on looking empty, and it was pruned
  against it, so the next pass alerted on every miner again.
- **A reused process ID doesn't inherit the full-read wait.** The record of
  when a process was last read in full was keyed by PID alone; a new process
  given that PID waited up to 10 minutes for its first full read.

### Security

- **The watcher's temp cleanup can't be turned on other files.** Running as
  SYSTEM, it deletes the `_MEI` folders the packaged program leaves in
  `C:\Windows\Temp`. Any user can create folders there. One named
  `_MEI...-stale` was deleted with no other check, and one named `_MEI...`
  needed only a marker file anyone can write. The user who made the folder
  could swap a subfolder for a junction while it was being deleted, and
  SYSTEM deleted wherever the junction led: a known route from a standard
  account to full control of the machine. Only folders owned by SYSTEM or
  Administrators are deleted now; a user can neither create nor write in one.
- **Renaming a running miner no longer borrows another file's signature.**
  Windows lets a running program be renamed, and the path MinerSentry asked
  about was the one it started from. A miner started outside the protected
  folders, renamed while running, with a signed program copied to its old
  path, was judged by that program's signature and trusted, which lowers its
  memory and name signals; quarantine looked for it under the old path and
  could not find it to stop it. The path now comes from the file the process
  is running (QueryFullProcessImageName), and that file is held open while its
  signature is checked so it can't be swapped mid-check.
- **The signature cache follows the file.** It was keyed by path alone, so a
  signed program checked once left "trusted" behind for whatever was written
  to that path later, for as long as the watcher ran. It is keyed by size,
  modification time and file ID as well.
- **The watcher's stop signal can't be planted.** Any user can create named
  objects in `Global\`, and an event that already exists comes back with its
  creator's permissions, not the ones MinerSentry asks for. A program running
  as the user that created `Global\MinerSentryWatcherStop` first could stop
  the watcher whenever it liked, and again each time the task restarted it.
  The watcher now listens only to an event SYSTEM created; one created by
  anyone else is ignored and the user is told.
- **The counter lock can't be held by a user.** The lock that keeps two
  copies from sampling counters at once was `Global\MinerSentry-PMC`. A user
  process that created and held it kept the watcher from ever sampling, which
  switched off the counter signal RandomX light mode depends on. The lock now
  lives in a private namespace only administrators can open.

## 1.0.4 (2026-12-13)

### Background watcher

- **Install it from the window.** A *Background watcher* button shows whether
  the watcher is installed and running, and installs, updates or removes it
  through one UAC prompt. It used to be command-line only. (#116)
- **It now keeps running.** The scheduled task was created with Windows'
  defaults, which don't start a task on battery power, stop it when a laptop is
  unplugged, and end it after 72 hours. On a laptop it often never ran, and on
  any machine it stopped watching on the third day. The task is now registered
  without those limits, restarts itself after a crash, and starts as soon as
  it's installed. (#116)
- **Its alerts reach you.** The watcher runs as SYSTEM in session 0, where a
  toast is accepted and shown to no one. Detections now appear as a message on
  each signed-in user's desktop. (#117)
- **Only administrators can stop it.** The task's permissions are set
  explicitly: your account can read whether it's running, and can't end,
  start, change or delete it. If an administrator ends it, the task repeats
  every minute and starts it again. (#116)
- **No duplicates, no leftovers.** Ending the packaged watcher killed only half
  of it. The other half kept running with nothing tracking it, the next start
  made a duplicate, and every stop (including a shutdown or reinstall) left
  about 30 MB in the SYSTEM temp folder. A new watcher now stops any leftover
  copy and deletes the folders it left. (#116)
- **Updating and removing it work.** Reinstalling stops the running watcher
  before replacing its program, which used to fail because the file was in use.
  Uninstalling also stops it and deletes the copy in Program Files. The
  `state` folder, which holds quarantined files, is kept.
- **Old installs are flagged.** The window tells you if the installed watcher
  has the old limits, runs an older MinerSentry, or (from 1.0.1) runs a program
  from a folder users can change. *Reinstall* fixes all three.

### Update check

- The window checks GitHub once at start-up and then daily for a newer release
  and for published security advisories that cover the running version. A
  banner explains what was found. Nothing is downloaded, and the request
  carries no identifier except the version. `minersentry-scan --check-update`
  runs the same check on demand. Set `update_check: false` in either config
  file to turn it off. (#118)

### Window

- The detail panel gets its full width back. The process table used to take
  nearly all of it, which wrapped every explanation after a word or two and
  pushed the event log out of sight. (#119)

### Detection

- The RandomX light-mode counter shape is no longer scored. In the
  false-positive corpus, plain SHA-256 hashing over a 16 MiB buffer matched
  it. It is still named in the detail. (#114)

## 1.0.3 (2026-12-02)

Security release. Upgrade from 1.0.2.

- **Elevated restore could plant an attacker's file**, and an elevated session
  trusted a journal anything running as you could reorder or delete. Elevated
  sessions now keep their journal and quarantine in an admin-only folder, and
  a restore copies the file instead of renaming it.
  [GHSA-3v8g-7mqf-4mhj](https://github.com/dmitryflynn/minersentry/security/advisories/GHSA-3v8g-7mqf-4mhj)
- **PowerShell loaded modules from your Documents folder** into scripts
  MinerSentry ran as Administrator. Scripts now use the system module folders
  only.
  [GHSA-595p-q4v7-f6xf](https://github.com/dmitryflynn/minersentry/security/advisories/GHSA-595p-q4v7-f6xf)
- Scheduled-task files are trusted only when an administrative account owns
  them, and the last `%SystemRoot%` paths now come from the Windows API. (#111)

## 1.0.2 (2026-12-01)

### Security

- **Alerts could run code as SYSTEM** through a crafted process name.
  [GHSA-h7xh-m282-796x](https://github.com/dmitryflynn/minersentry/security/advisories/GHSA-h7xh-m282-796x)
- **The watcher was installed from wherever you ran it**, and Windows tools
  were started by bare name.
  [GHSA-cmmf-rrfv-9cgr](https://github.com/dmitryflynn/minersentry/security/advisories/GHSA-cmmf-rrfv-9cgr)
- Elevated undo trusted the actions journal; temporary files read by
  privileged steps sat in `%TEMP%`; the admin config location came from the
  environment. (#99, #101, #103, #108)

### Detection

- Hardware counters on Windows through an ETW kernel trace, no driver needed.
  The `perf` signal was rebuilt around RandomX's measured shape: few branches,
  heavy L3 traffic that mostly hits. (#19)
- Share-submission cadence, a corroborating signal that survives TLS and port
  443.
- The resolver cache is read for pool lookups.
- Processes that start and exit between two passes are recorded.
- Containers and pods are attributed.
- GPU compute is seen on Intel and AMD, not only NVIDIA.
- A mining browser tab is caught.

### Response

- **Block its address** and **Undo an action** in the window and on the
  command line. Undo covers autostart removals, quarantined files and firewall
  blocks. (#97)
- Defence tampering is surfaced in the window, with an undo.
- Many autostart parsing fixes: task XML read from disk as UTF-16, Winlogon
  checked element by element, `%VARS%` expanded, and Defender exclusions
  matched by path component.

## 1.0.1 (2026-11-11)

- Covers the remaining autostart locations. (#11)
- Every `ImagePath` spelling is resolved, and a rogue kernel driver is weighed.
- The removal paths are verified by running them for real, not by mocks.

## 1.0.0 (2026-11-10)

First release: a behavioural detector for CPU and GPU miners on Windows and
Linux, built from CPU shape, memory fingerprints, the RandomX dataset, network,
names and arguments, plus the evasion probe and an autostart scan.
