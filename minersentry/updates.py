"""Is there a newer MinerSentry, and does this one have known security holes?

1.0.1 and 1.0.2 have published security advisories, and nothing told the
people running them. This asks GitHub's public API two questions:

- the latest release (`/releases/latest`, which skips drafts and pre-releases);
- the repository's published security advisories, to see whether any covers
  the version that is running.

It only reads. Nothing is downloaded or run, and the links it shows are built
here from a fixed repository and a validated version or advisory ID, never
taken from the response. The request carries no identifier beyond the
version in the User-Agent (GitHub's API rejects requests without one), and
it goes to api.github.com over verified TLS only: a redirect anywhere else is
refused.

The window checks a few seconds after it opens and once a day after that;
`minersentry-scan --check-update` checks on demand. The background watcher
never does: it runs as SYSTEM and has no one to tell. `update_check: false`
in either config file turns it off.
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from . import __version__

REPO = "dmitryflynn/minersentry"
API_HOST = "api.github.com"
LATEST_URL = f"https://{API_HOST}/repos/{REPO}/releases/latest"
ADVISORIES_URL = (f"https://{API_HOST}/repos/{REPO}/security-advisories"
                  "?state=published&per_page=100")
PACKAGE = "minersentry"
MAX_BYTES = 1 << 20          # both answers are a few KiB
TIMEOUT = 10.0

_VERSION = re.compile(r"^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
_GHSA = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
_BOUND = re.compile(r"^(<=|>=|<|>|=)\s*v?(\d{1,4}(?:\.\d{1,4}){0,2})$")
_SEVERITIES = ("critical", "high", "medium", "low")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def parse_version(text) -> tuple[int, int, int] | None:
    """'1.0.3' or 'v1.0.3' as (1, 0, 3); None for anything else. Pure."""
    if not isinstance(text, str):
        return None
    m = _VERSION.match(text.strip())
    return tuple(int(g) for g in m.groups()) if m else None


def _padded(text: str) -> tuple[int, int, int]:
    parts = [int(p) for p in text.split(".")]
    return tuple((parts + [0, 0, 0])[:3])


def in_range(version: tuple[int, int, int], spec) -> bool | None:
    """Does `version` fall in a GitHub advisory range such as '<= 1.0.2' or
    '>= 1.0.0, < 1.0.3'? None when the range cannot be read. Pure."""
    if not isinstance(spec, str) or not spec.strip():
        return None
    for part in spec.split(","):
        m = _BOUND.match(part.strip())
        if not m:
            return None
        op, bound = m.group(1), _padded(m.group(2))
        ok = {"<=": version <= bound, ">=": version >= bound, "<": version < bound,
              ">": version > bound, "=": version == bound}[op]
        if not ok:
            return False
    return True


def _clean(text, limit: int = 200) -> str:
    """Text from the response, safe to show: no control characters, bounded."""
    if not isinstance(text, str):
        return ""
    text = _CONTROL.sub(" ", text).strip()
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def release_url(version: tuple[int, int, int]) -> str:
    return f"https://github.com/{REPO}/releases/tag/v{'.'.join(map(str, version))}"


def advisory_url(ghsa_id: str) -> str:
    return f"https://github.com/{REPO}/security/advisories/{ghsa_id}"


@dataclass(frozen=True)
class Advisory:
    ghsa_id: str
    summary: str
    severity: str
    fixed_in: str          # "" when the advisory names no patched version

    @property
    def url(self) -> str:
        return advisory_url(self.ghsa_id)


@dataclass(frozen=True)
class UpdateStatus:
    current: str
    latest: tuple[int, int, int] | None = None
    advisories: tuple[Advisory, ...] = ()   # the ones covering `current`
    error: str = ""
    notes: tuple[str, ...] = field(default=())

    @property
    def newer(self) -> bool:
        cur = parse_version(self.current)
        return bool(self.latest and cur and self.latest > cur)

    @property
    def latest_text(self) -> str:
        return ".".join(map(str, self.latest)) if self.latest else ""

    @property
    def url(self) -> str:
        return release_url(self.latest) if self.latest else f"https://github.com/{REPO}/releases"

    @property
    def needs_attention(self) -> bool:
        return bool(self.advisories) or self.newer

    def headline(self) -> str:
        n = len(self.advisories)
        if n:
            fix = f" Update to {self.latest_text}." if self.newer else ""
            return (f"MinerSentry {self.current} has {n} published security "
                    f"advisor{'y' if n == 1 else 'ies'}.{fix}")
        if self.newer:
            return f"MinerSentry {self.latest_text} is available (you have {self.current})."
        if self.error:
            return f"Could not check for updates: {self.error}"
        return f"MinerSentry {self.current} is up to date."

    def as_dict(self) -> dict:
        return {"current": self.current, "latest": self.latest_text or None,
                "update_available": self.newer, "url": self.url,
                "advisories": [{"id": a.ghsa_id, "summary": a.summary,
                                "severity": a.severity, "fixed_in": a.fixed_in,
                                "url": a.url} for a in self.advisories],
                "error": self.error or None, "notes": list(self.notes)}


def latest_from(data) -> tuple[int, int, int] | None:
    """The version of a `/releases/latest` answer. Pure."""
    if not isinstance(data, dict) or data.get("draft") or data.get("prerelease"):
        return None
    return parse_version(data.get("tag_name"))


def advisories_from(data, current: str) -> tuple[list[Advisory], list[str]]:
    """The published advisories covering `current`, and notes on any that
    could not be judged. Pure."""
    version = parse_version(current)
    found: list[Advisory] = []
    notes: list[str] = []
    if version is None or not isinstance(data, list):
        return found, notes
    for item in data:
        if not isinstance(item, dict) or item.get("state") != "published" \
                or item.get("withdrawn_at"):
            continue
        ghsa = item.get("ghsa_id")
        if not isinstance(ghsa, str) or not _GHSA.match(ghsa):
            continue
        hit, fixed = False, ""
        for vuln in item.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            package = vuln.get("package") or {}
            if not isinstance(package, dict) or \
                    str(package.get("name", "")).strip().lower() != PACKAGE:
                continue
            covered = in_range(version, vuln.get("vulnerable_version_range"))
            if covered is None:
                notes.append(f"{ghsa}: could not read its affected versions")
                continue
            if covered:
                hit = True
                patched = parse_version(str(vuln.get("patched_versions") or "").strip())
                fixed = ".".join(map(str, patched)) if patched else ""
        if hit:
            severity = str(item.get("severity") or "").lower()
            found.append(Advisory(ghsa, _clean(item.get("summary")) or ghsa,
                                  severity if severity in _SEVERITIES else "unknown",
                                  fixed))
    return found, notes


# -- the network part --------------------------------------------------------
class _StayOnApiHost(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https://api.github.com."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        if target.scheme != "https" or target.hostname != API_HOST:
            raise urllib.error.HTTPError(newurl, code, "redirect away from the API refused",
                                         headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener():
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _StayOnApiHost())


def fetch_json(url: str, timeout: float = TIMEOUT):
    """GET a fixed API URL and parse it. Raises on any failure."""
    if urllib.parse.urlsplit(url).hostname != API_HOST or not url.startswith("https://"):
        raise ValueError("refusing a URL off the API host")
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": f"MinerSentry/{__version__}",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with _opener().open(req, timeout=timeout) as resp:
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("answer too large")
    return json.loads(body.decode("utf-8"))


def _why(e: Exception) -> str:
    if isinstance(e, urllib.error.HTTPError):
        if e.code in (403, 429):
            return "GitHub's rate limit was reached; it will be tried again later"
        if e.code == 404:
            return "no release found"
        return f"GitHub answered {e.code}"
    if isinstance(e, urllib.error.URLError):
        return f"no connection ({_clean(str(e.reason), 120)})"
    if isinstance(e, (TimeoutError, OSError)):
        return "no connection"
    return f"unreadable answer ({type(e).__name__})"


def check(current: str = __version__, fetch=fetch_json) -> UpdateStatus:
    """Ask GitHub. Never raises: a failure is reported in `error`.

    The two questions are asked separately, so a failure of one still
    answers the other: the advisories matter more than the release.
    """
    errors: list[str] = []
    latest = None
    try:
        latest = latest_from(fetch(LATEST_URL))
        if latest is None:
            errors.append("the latest release has no readable version")
    except Exception as e:  # noqa: BLE001 - an update check must never break the app
        errors.append(_why(e))
    advisories: list[Advisory] = []
    notes: list[str] = []
    try:
        advisories, notes = advisories_from(fetch(ADVISORIES_URL), current)
    except Exception as e:  # noqa: BLE001
        why = _why(e)
        if why not in errors:
            errors.append(f"could not read the security advisories: {why}")
    return UpdateStatus(current, latest, tuple(advisories), "; ".join(errors), tuple(notes))
