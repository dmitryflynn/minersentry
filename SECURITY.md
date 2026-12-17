# Security policy

MinerSentry is a defensive tool that reads other processes' memory, arguments
and network connections, and can suspend processes, move files and add firewall
rules. That is a lot of reach, so this file says what it does with it, what it
deliberately does not do, and how to report something.

## Reporting a vulnerability

Use GitHub's **Report a vulnerability** button under
[Security → Advisories](https://github.com/dmitryflynn/minersentry/security/advisories),
which keeps the report private until there is a fix. If that is not available
to you, open an issue with no detail beyond "security report, please contact me"
and a way to reach you.

Please include what you ran, what happened, and what you expected. A proof of
concept helps; a reproduction on a clean machine helps most.

Expect an acknowledgement within a week. I maintain this on my own time, so a
fix may take longer than that, and I will tell you where it stands rather than
leave you waiting. If you want credit in the release notes, say so.

**In scope:** anything that lets a non-administrator weaken or silence
detection, read data MinerSentry collects, escalate privileges through the
service, or make a response action destroy something it should not.

**Out of scope:** missing a miner. Evasion is a detection limitation, not a
vulnerability — the README lists the ones I know about, and I would still
like to hear about new ones as a normal issue.

## What it reads, and what it keeps

- **Process memory**, read-only, for the fingerprint scan. Only the *labels* of
  what matched are kept, never the bytes.
- **Command lines**, which routinely contain secrets. Only matched indicator
  labels are kept. Wallet addresses, passwords and worker names are read and
  discarded, and a test asserts they never reach a label. Pool endpoints are
  the one exception, because the host and port are the actionable part.
- **Connections, GPU telemetry, autostart entries**: metadata only.
- **Two kinds of network call, both optional.** Resolving the bundled pool
  domains through DNS (`pool_intel_enabled: false` turns it off), and the
  window's update check: a daily read of this repository's latest release and
  published security advisories from `api.github.com`, which sends nothing but
  the request itself and `MinerSentry/<version>` as the User-Agent
  (`update_check: false` turns it off; `--check-update` asks on demand).
  Nothing is downloaded, there is no telemetry, and the background watcher
  never checks for updates.

Everything persistent lives under `%LOCALAPPDATA%\MinerSentry` (`~` on Linux):
`detections.log` (rotated at 5 MiB), `actions.jsonl` (what a response action
did, so it can be undone) and the `quarantine` folder. All three are safe to
delete. An elevated session keeps its own `actions.jsonl` and quarantine in
`%ProgramFiles%\MinerSentry\state` (`/var/lib/minersentry`), which only
administrators can open, and the installed watcher logs under the SYSTEM
profile.

## Trust boundaries

- **The per-user config file cannot weaken detection.** Anything running as you
  can write it, so it may only tune scan timing within bounds and *add* miner
  names and pool ports. Everything else is ignored and reported. Full tuning
  requires the admin config, honoured only from a location a normal user cannot
  write (Program Files, or root-owned `/etc/minersentry`).
- **MinerSentry identifies itself by process ID**, and by its own file path when
  packaged — never by name. Naming a miner `MinerSentry.exe` does not hide it.
- **Signed does not mean trusted.** A signature earns nothing in Temp, Roaming,
  the Recycle Bin or Fonts, and interpreters and injection hosts (`python`,
  `node`, `svchost`, `explorer`, …) are never dampened at all. The signature
  checked is the file the process is running now, held open during the check:
  a running program can be renamed, and the path it started from may by then
  hold a different, signed file.
- **Response actions never run on their own.** Suspend, quarantine, autostart
  removal and firewall rules are each confirmed, journalled, and reversible.
  Terminate is confirmed too, but it cannot be undone.
- **The background service runs as SYSTEM or root** so a miner running as you
  cannot kill it, end its scheduled task, or change it. If an administrator
  ends it, the task starts it again within a minute. Against something that is
  already administrator it has no protection at all.
- **Nothing a user creates can steer the service.** Any user may create named
  objects in `Global\`, so the service listens for a stop request only on an
  event SYSTEM created, and its counter lock lives in a private namespace
  only administrators can open.

## Known weaknesses

These are documented rather than hidden, with the reasoning in the README:
RandomX light mode avoids the dataset signal and reaches only Suspicious
without strings, arguments or a pool connection; padding a busy process past
768 MiB (128 MiB for one running from a system or program folder) can hide
strings in the sampling gaps; Linux exposes no TCP connection age; reading
another user's memory or arguments needs elevation; and the probe's decoys are
distinguishable by a determined miner.

## Supported versions

The latest tag is what gets fixes. There are no backports.
