"""The update check (#118): version ranges, what is believed, and that nothing
in the answer chooses where a link points. No test touches the network."""

import json
import urllib.error

import pytest

from minersentry import cli, updates
from minersentry.config import Config, _apply

ADVISORY = {
    "ghsa_id": "GHSA-595p-q4v7-f6xf", "state": "published", "withdrawn_at": None,
    "severity": "high",
    "summary": "Elevated PowerShell scripts loaded modules from user-writable folders",
    "vulnerabilities": [{"package": {"ecosystem": "other", "name": "MinerSentry"},
                         "vulnerable_version_range": "<= 1.0.2",
                         "patched_versions": "1.0.3"}],
}


def advisory(**changes):
    a = json.loads(json.dumps(ADVISORY))
    a.update(changes)
    return a


def fetcher(latest=None, advisories=None, fail=()):
    def fetch(url):
        if url == updates.LATEST_URL:
            if "latest" in fail:
                raise urllib.error.URLError("offline")
            return latest if latest is not None else {"tag_name": "v1.0.4"}
        if url == updates.ADVISORIES_URL:
            if "advisories" in fail:
                raise urllib.error.URLError("offline")
            return advisories if advisories is not None else [ADVISORY]
        raise AssertionError(url)
    return fetch


# == versions and ranges ======================================================
@pytest.mark.parametrize("text,want", [("1.0.3", (1, 0, 3)), ("v1.0.3", (1, 0, 3)),
                                       (" 2.10.0 ", (2, 10, 0)), ("1.0", None),
                                       ("1.0.3-rc1", None), ("", None), (None, None),
                                       ("v1.0.3\n<script>", None)])
def test_parse_version(text, want):
    assert updates.parse_version(text) == want


@pytest.mark.parametrize("spec,version,want", [
    ("<= 1.0.2", (1, 0, 2), True), ("<= 1.0.2", (1, 0, 3), False),
    ("< 1.0.3", (1, 0, 2), True), ("< 1.0.3", (1, 0, 3), False),
    (">= 1.0.0, < 1.0.3", (1, 0, 1), True), (">= 1.0.0, < 1.0.3", (0, 9, 9), False),
    ("= 1.0.1", (1, 0, 1), True), ("= 1.0.1", (1, 0, 2), False),
    ("<= 1.1", (1, 1, 0), True), ("> 1", (1, 0, 1), True),
])
def test_ranges(spec, version, want):
    assert updates.in_range(version, spec) is want


@pytest.mark.parametrize("spec", ["", None, "~1.0", "<=", "1.0.2", "<= 1.0.2 || 2.0"])
def test_an_unreadable_range_is_unknown_not_safe(spec):
    assert updates.in_range((1, 0, 2), spec) is None


# == what the advisories answer means ==========================================
def test_an_advisory_covering_this_version_is_reported():
    found, notes = updates.advisories_from([ADVISORY], "1.0.2")
    assert [a.ghsa_id for a in found] == ["GHSA-595p-q4v7-f6xf"]
    assert found[0].fixed_in == "1.0.3" and found[0].severity == "high" and notes == []
    assert updates.advisories_from([ADVISORY], "1.0.3") == ([], [])


@pytest.mark.parametrize("bad", [
    advisory(state="draft"), advisory(withdrawn_at="2026-12-01T00:00:00Z"),
    advisory(ghsa_id="GHSA-aaaa-bbbb-1111"), advisory(ghsa_id="../../evil"),
    advisory(vulnerabilities=[{"package": {"name": "other-tool"},
                               "vulnerable_version_range": "<= 9.9.9"}]),
    "not an object", None,
])
def test_advisories_that_do_not_apply_are_ignored(bad):
    assert updates.advisories_from([bad], "1.0.2")[0] == []


def test_an_unreadable_range_is_noted_not_silently_dropped():
    odd = advisory(vulnerabilities=[{"package": {"name": "minersentry"},
                                     "vulnerable_version_range": "~1.0"}])
    found, notes = updates.advisories_from([odd], "1.0.2")
    assert found == [] and "could not read" in notes[0]


def test_response_text_is_cleaned_before_it_is_shown():
    loud = advisory(summary="line one\nline two\x1b[31m" + "x" * 500, severity="extreme")
    a = updates.advisories_from([loud], "1.0.2")[0][0]
    assert "\n" not in a.summary and "\x1b" not in a.summary and len(a.summary) <= 200
    assert a.severity == "unknown"


def test_links_are_built_here_not_taken_from_the_answer():
    hostile = {"tag_name": "v1.0.4", "html_url": "https://evil.example/download"}
    status = updates.check("1.0.2", fetch=fetcher(latest=hostile))
    assert status.url == "https://github.com/dmitryflynn/minersentry/releases/tag/v1.0.4"
    assert status.advisories[0].url.startswith(
        "https://github.com/dmitryflynn/minersentry/security/advisories/GHSA-")


@pytest.mark.parametrize("data", [{"tag_name": "v1.0.5", "prerelease": True},
                                  {"tag_name": "v1.0.5", "draft": True},
                                  {"tag_name": "nightly"}, [], None])
def test_only_a_plain_release_counts(data):
    assert updates.latest_from(data) is None


# == check() ===================================================================
def test_check_reports_a_newer_release_and_the_advisories():
    status = updates.check("1.0.2", fetch=fetcher())
    assert status.newer and status.needs_attention and status.error == ""
    assert status.headline() == ("MinerSentry 1.0.2 has 1 published security "
                                 "advisory. Update to 1.0.4.")


def test_up_to_date():
    status = updates.check("1.0.4", fetch=fetcher())
    assert not status.needs_attention
    assert status.headline() == "MinerSentry 1.0.4 is up to date."


def test_a_build_newer_than_the_release_is_not_told_to_downgrade():
    assert not updates.check("1.1.0", fetch=fetcher()).newer


def test_advisories_still_answer_when_the_release_question_fails():
    status = updates.check("1.0.2", fetch=fetcher(fail=("latest",)))
    assert status.advisories and status.latest is None and "no connection" in status.error
    assert "1 published security advisory" in status.headline()


def test_a_failed_advisory_read_is_never_reported_as_up_to_date():
    status = updates.check("1.0.4", fetch=fetcher(fail=("advisories",)))
    assert "security advisories" in status.error
    assert "up to date" not in status.headline()


def test_offline_is_one_message_not_two():
    status = updates.check("1.0.4", fetch=fetcher(fail=("latest", "advisories")))
    assert status.error.count("no connection") == 1


def test_check_never_raises():
    def boom(url):
        raise RuntimeError("anything")
    status = updates.check("1.0.4", fetch=boom)
    assert status.error and not status.needs_attention


def test_rate_limit_is_explained():
    def limited(url):
        raise urllib.error.HTTPError(url, 403, "rate limited", {}, None)
    assert "rate limit" in updates.check("1.0.4", fetch=limited).error


# == the network layer refuses to go anywhere else ==============================
@pytest.mark.parametrize("url", ["http://api.github.com/repos/x",
                                 "https://evil.example/repos/x",
                                 "https://api.github.com.evil.example/x",
                                 "file:///etc/passwd"])
def test_fetch_refuses_other_hosts(url):
    with pytest.raises(ValueError):
        updates.fetch_json(url)


@pytest.mark.parametrize("target", ["https://evil.example/x", "http://api.github.com/x"])
def test_redirects_off_the_api_host_are_refused(target):
    import urllib.request
    handler = updates._StayOnApiHost()
    req = urllib.request.Request(updates.LATEST_URL)
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(req, None, 302, "Found", {}, target)


def test_a_redirect_within_the_api_host_is_followed():
    import urllib.request
    req = urllib.request.Request(updates.LATEST_URL)
    new = updates._StayOnApiHost().redirect_request(
        req, None, 301, "Moved", {}, "https://api.github.com/repositories/1/releases/latest")
    assert new.full_url.startswith("https://api.github.com/")


def test_an_oversized_answer_is_refused(monkeypatch):
    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return b"[" + b" " * n

    class Opener:
        def open(self, req, timeout):
            assert req.get_header("User-agent").startswith("MinerSentry/")
            return Resp()
    monkeypatch.setattr(updates, "_opener", lambda: Opener())
    with pytest.raises(ValueError):
        updates.fetch_json(updates.LATEST_URL)


# == config: the user may opt out, not opt back in over the admin ==============
def test_update_check_is_on_by_default_and_the_user_may_turn_it_off():
    assert Config().update_check is True
    warnings = []
    assert _apply(Config(), {"update_check": False}, warnings, restricted=True,
                  src="user").update_check is False
    assert warnings == []


def test_the_user_cannot_turn_on_what_the_admin_turned_off():
    admin_off = _apply(Config(), {"update_check": False}, [], restricted=False, src="admin")
    assert _apply(admin_off, {"update_check": True}, [], restricted=True,
                  src="user").update_check is False


def test_a_non_boolean_is_rejected():
    warnings = []
    assert _apply(Config(), {"update_check": "no"}, warnings, restricted=True,
                  src="user").update_check is True
    assert warnings


# == the command line ==========================================================
@pytest.mark.parametrize("version,fail,code", [("1.0.4", (), 0), ("1.0.2", (), 2),
                                                ("1.0.4", ("latest", "advisories"), 1)])
def test_check_update_exit_codes(monkeypatch, capsys, version, fail, code):
    monkeypatch.setattr(updates, "check", lambda: _real_check(version, fail))
    assert cli.main(["--check-update"]) == code


def test_check_update_json(monkeypatch, capsys):
    monkeypatch.setattr(updates, "check", lambda: _real_check("1.0.2", ()))
    assert cli.main(["--check-update", "--json"]) == 2
    data = json.loads(capsys.readouterr().out)
    assert data["update_available"] and data["advisories"][0]["id"] == "GHSA-595p-q4v7-f6xf"


_original_check = updates.check


def _real_check(version, fail):
    return _original_check(version, fetch=fetcher(fail=fail))
