"""Breach Intelligence v2: rule-level checks, cache, offline DB, account breaches, reasons.

Author/Owner: Ali Azimzada (Core Architect)

All network access goes through ``httpx.MockTransport``: the suite passes offline.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import time
from pathlib import Path

import httpx
import pytest

from leaklens import fakes
from leaklens.detectors.regex import default_rules, load_rules
from leaklens.intel.accounts import AccountChecker, normalize_email
from leaklens.intel.breach import (
    BreachChecker,
    OfflineBreachDB,
    RangeCache,
    password_to_check,
    sha1_prefix_suffix,
)
from leaklens.masking import mask_email, mask_emails, redact_line
from leaklens.models import BreachStatus, Severity
from leaklens.reporting import write_reports
from leaklens.scanner import ScanOptions, scan_target
from tests.conftest import assert_no_leak, commit_file, git, requires_git


def _client(handler) -> httpx.Client:  # type: ignore[no-untyped-def]
    return httpx.Client(transport=httpx.MockTransport(handler))


def _sha1(text: str) -> str:
    return hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest().upper()


def _range_handler(found: dict[str, int], seen: list[str] | None = None):  # type: ignore[no-untyped-def]
    """A Pwned Passwords mock answering ``found`` (password -> count) plus padding."""
    by_prefix: dict[str, list[str]] = {}
    for pw, n in found.items():
        prefix, suffix = sha1_prefix_suffix(pw)
        by_prefix.setdefault(prefix, []).append(f"{suffix}:{n}")

    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(str(request.url))
        prefix = request.url.path.rsplit("/", 1)[-1]
        rows = [*by_prefix.get(prefix, []), f"{'F' * 35}:0"]  # padding row
        return httpx.Response(200, text="\r\n".join(rows))

    return handler


# ------------------------------------------------------------------ rules / npmrc


def test_breach_check_is_set_per_rule_and_never_for_api_tokens() -> None:
    rules = {r.id: r for r in default_rules()}
    for rid in ("generic-password", "database-uri", "url-credentials", "xml-password",
                "npmrc-auth"):
        assert rules[rid].breach_check, rid
    for rid in ("aws-access-key-id", "github-pat", "stripe-live-secret-key", "jwt"):
        assert not rules[rid].breach_check, rid


def test_breach_check_defaults_by_category_for_custom_rules(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text(
        "rules:\n"
        "  - {id: my-pw, name: P, category: password, base_severity: high, regex: 'pw=(\\S+)'}\n"
        "  - {id: my-key, name: K, category: api-key, base_severity: high, regex: 'k=(\\S+)'}\n"
        "  - {id: my-off, name: O, category: password, base_severity: high, regex: 'o=(\\S+)',"
        " breach_check: false}\n",
        encoding="utf-8",
    )
    got = {r.id: r.breach_check for r in load_rules(path)}
    assert got == {"my-pw": True, "my-key": False, "my-off": False}


@requires_git
def test_api_token_rules_never_send_a_request(make_repo) -> None:
    repo = make_repo()
    commit_file(repo, "aws.py", f'KEY = "{fakes.make("aws-access-key-id", seed=3)}"\n', "aws")
    seen: list[str] = []
    result = scan_target(
        str(repo), options=ScanOptions(check_breach=True),
        http_client=_client(_range_handler({}, seen)),
    )
    assert result.findings and seen == []
    assert all(f.breach_status == BreachStatus.UNKNOWN for f in result.findings)


def test_npmrc_auth_checks_only_the_password_half() -> None:
    pw = fakes.password(random.Random(11))
    auth = base64.b64encode(f"deploy-bot:{pw}".encode()).decode()
    assert password_to_check("npmrc-auth", auth) == pw
    # _authToken values are random registry tokens, not user:password: skipped
    assert password_to_check("npmrc-auth", "npm_" + "a1B2c3D4" * 4) is None
    assert password_to_check("npmrc-auth", "not base64!!") is None
    assert password_to_check("generic-password", pw) == pw

    seen: list[str] = []
    checker = BreachChecker(_client(_range_handler({pw: 9}, seen)), use_cache=False)
    answer = checker.lookup(password_to_check("npmrc-auth", auth) or "")
    assert answer.status == BreachStatus.FOUND and answer.count == 9
    assert seen[0].endswith("/range/" + _sha1(pw)[:5])
    assert _sha1(auth)[:5] not in seen[0] or _sha1(auth)[:5] == _sha1(pw)[:5]


# ------------------------------------------------------------------ k-anonymity + count


def test_only_five_hash_chars_are_sent_and_count_is_parsed() -> None:
    pw = fakes.password(random.Random(1))
    seen: list[str] = []
    checker = BreachChecker(_client(_range_handler({pw: 1234}, seen)), use_cache=False)
    answer = checker.lookup(pw)
    assert (answer.status, answer.count, answer.source) == (BreachStatus.FOUND, 1234, "api")
    assert len(seen) == 1 and seen[0].endswith("/range/" + _sha1(pw)[:5])
    assert _sha1(pw)[5:] not in seen[0] and pw not in seen[0]


def test_padding_rows_never_count_as_found() -> None:
    pw = fakes.password(random.Random(2))
    _, suffix = sha1_prefix_suffix(pw)
    checker = BreachChecker(
        _client(lambda r: httpx.Response(200, text=f"{suffix}:0\r\n{'A' * 35}:5")),
        use_cache=False,
    )
    assert checker.lookup(pw).status == BreachStatus.NOT_FOUND


def test_429_honours_retry_after_once() -> None:
    pw = fakes.password(random.Random(3))
    _, suffix = sha1_prefix_suffix(pw)
    calls: list[int] = []
    slept: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "3"})
        return httpx.Response(200, text=f"{suffix}:2")

    checker = BreachChecker(_client(handler), use_cache=False, sleep=slept.append)
    assert checker.lookup(pw).status == BreachStatus.FOUND
    assert slept == [3.0] and len(calls) == 2


def test_network_failure_is_unknown_and_trips_the_breaker() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    checker = BreachChecker(_client(boom), use_cache=False)
    assert checker.lookup("first-password").status == BreachStatus.UNKNOWN
    assert checker.lookup("second-password").status == BreachStatus.UNKNOWN
    assert checker.requests == 1 and "unknown" in checker.errors[0]


# ------------------------------------------------------------------ disk cache


def test_disk_cache_second_run_sends_no_request(tmp_path: Path) -> None:
    pw = fakes.password(random.Random(4))
    seen: list[str] = []
    first = BreachChecker(_client(_range_handler({pw: 5}, seen)), cache_dir=tmp_path)
    assert first.lookup(pw).count == 5 and len(seen) == 1

    second = BreachChecker(_client(_range_handler({}, seen)), cache_dir=tmp_path)
    answer = second.lookup(pw)
    assert (answer.status, answer.count, answer.source) == (BreachStatus.FOUND, 5, "cache")
    assert len(seen) == 1 and second.requests == 0 and second.cache.hits == 1


def test_cache_file_holds_no_secret_and_no_full_hash(tmp_path: Path) -> None:
    pw = fakes.password(random.Random(5))
    BreachChecker(_client(_range_handler({pw: 5})), cache_dir=tmp_path).lookup(pw)
    files = list((tmp_path / "hibp").iterdir())
    assert [f.name for f in files] == [_sha1(pw)[:5]]
    body = files[0].read_text(encoding="ascii")
    assert_no_leak(body, pw)
    assert _sha1(pw) not in body  # the 40-char hash never touches disk
    assert ":0" not in body  # padding is not stored either


def test_cache_expires_after_ttl(tmp_path: Path) -> None:
    pw = fakes.password(random.Random(6))
    BreachChecker(_client(_range_handler({pw: 5})), cache_dir=tmp_path).lookup(pw)
    path = tmp_path / "hibp" / _sha1(pw)[:5]
    old = time.time() - 8 * 24 * 3600
    os.utime(path, (old, old))
    seen: list[str] = []
    again = BreachChecker(_client(_range_handler({pw: 6}, seen)), cache_dir=tmp_path)
    assert again.lookup(pw).count == 6 and len(seen) == 1


def test_cache_ignores_path_tricks(tmp_path: Path) -> None:
    cache = RangeCache(tmp_path)
    cache.put("../../x", {"A" * 35: 1})
    assert cache.get("../../x") is None and not (tmp_path / "x").exists()


# ------------------------------------------------------------------ offline DB


def _corpus(tmp_path: Path, passwords: dict[str, int], crlf: bool, lower: bool) -> Path:
    rng = random.Random(7)
    rows = {_sha1(p): n for p, n in passwords.items()}
    while len(rows) < 400:
        rows["".join(rng.choice("0123456789ABCDEF") for _ in range(40))] = rng.randint(1, 99)
    eol = "\r\n" if crlf else "\n"
    text = eol.join(f"{h.lower() if lower else h}:{n}" for h, n in sorted(rows.items())) + eol
    path = tmp_path / "pwned.txt"
    path.write_bytes(text.encode("ascii"))
    return path


@pytest.mark.parametrize("crlf", [True, False])
@pytest.mark.parametrize("lower", [True, False])
def test_offline_db_binary_search_every_position(tmp_path: Path, crlf: bool, lower: bool) -> None:
    path = _corpus(tmp_path, {}, crlf, lower)
    lines = path.read_text(encoding="ascii").split()
    db = OfflineBreachDB(path)
    for line in lines:  # first, middle and last record, and everything between
        h, _, n = line.partition(":")
        assert db.count(h) == int(n)
    assert db.count("0" * 40) == 0 or lines[0].startswith("0" * 40)
    assert db.count("F" * 40) == 0 or lines[-1].upper().startswith("F" * 40)
    assert db.count(_sha1("definitely-not-in-the-corpus")) == 0


def test_offline_db_makes_no_network_request(tmp_path: Path) -> None:
    pw = fakes.password(random.Random(8))
    path = _corpus(tmp_path, {pw: 77}, crlf=True, lower=False)

    def boom(request: httpx.Request) -> httpx.Response:
        raise AssertionError("network used in offline mode")

    checker = BreachChecker(_client(boom), offline_db=path)
    answer = checker.lookup(pw)
    assert (answer.status, answer.count, answer.source) == (BreachStatus.FOUND, 77, "offline-db")
    assert checker.lookup("not-in-corpus-pw").status == BreachStatus.NOT_FOUND
    assert checker.requests == 0


def test_offline_db_missing_file() -> None:
    with pytest.raises(FileNotFoundError):
        OfflineBreachDB(Path("no-such-corpus.txt"))


# ------------------------------------------------------------------ accounts

XON_FOUND = {
    "ExposedBreaches": {
        "breaches_details": [
            {"breach": "OldForum", "xposed_date": "2014",
             "xposed_data": "Email addresses;Usernames", "xposed_records": 1000},
            {"breach": "BigShop", "xposed_date": "2021",
             "xposed_data": "Email addresses;Passwords;Names", "xposed_records": 2_500_000},
            {"breach": "bigshop", "xposed_date": "2021", "xposed_data": "Email addresses"},
        ]
    },
    "BreachesSummary": {"site": "OldForum;BigShop"},
}
XON_EMPTY = {"BreachMetrics": None, "BreachesSummary": {"site": ""}, "ExposedBreaches": None}


def test_xposedornot_found_parses_breaches_and_dedupes() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=XON_FOUND)

    checker = AccountChecker(_client(handler), min_interval=0)
    res = checker.check("Alice.Smith@Corp.example.com")
    assert res.status == BreachStatus.FOUND and res.source == "xposedornot"
    assert [b.name for b in res.breaches] == ["OldForum", "BigShop"]
    big = res.breaches[1]
    assert big.leaked_passwords and big.records == 2_500_000 and big.date == "2021"
    assert seen[0].url.host == "api.xposedornot.com"
    assert seen[0].url.params["email"] == "alice.smith@corp.example.com"


@pytest.mark.parametrize(
    "response",
    [httpx.Response(200, json=XON_EMPTY), httpx.Response(200, json={"Error": "Not found"}),
     httpx.Response(404, json={"Error": "Not found"})],
)
def test_xposedornot_not_found_shapes(response: httpx.Response) -> None:
    checker = AccountChecker(_client(lambda r: response), min_interval=0)
    assert checker.check("nobody@example.com").status == BreachStatus.NOT_FOUND


@pytest.mark.parametrize("key", [None, "k" * 32])
@pytest.mark.parametrize(
    "body",
    [["unexpected"], "text", {"ExposedBreaches": ["x"]},
     {"ExposedBreaches": {"breaches_details": "x"}}, {"Name": "Adobe"}],
)
def test_unexpected_response_shapes_are_unknown_not_a_crash(key, body) -> None:
    """A provider that changes its JSON must not abort the scan."""
    checker = AccountChecker(
        _client(lambda r: httpx.Response(200, json=body)), hibp_api_key=key, min_interval=0
    )
    result = checker.check("someone@example.com")
    assert result.status in (BreachStatus.UNKNOWN, BreachStatus.NOT_FOUND)


def test_hibp_v3_with_key_found_404_and_headers(monkeypatch) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if "found%40example.com" in str(request.url):
            return httpx.Response(200, json=[{"Name": "Adobe", "Title": "Adobe",
                                              "BreachDate": "2013-10-04", "PwnCount": 152445165,
                                              "DataClasses": ["Email addresses", "Passwords"]}])
        return httpx.Response(404)

    checker = AccountChecker(_client(handler), hibp_api_key="k" * 32, min_interval=0)
    res = checker.check("found@example.com")
    assert res.status == BreachStatus.FOUND and res.source == "hibp"
    assert res.breaches[0].name == "Adobe" and res.breaches[0].leaked_passwords
    assert checker.check("clean@example.com").status == BreachStatus.NOT_FOUND
    req = seen[0]
    assert req.url.host == "haveibeenpwned.com" and req.headers["hibp-api-key"] == "k" * 32
    assert req.headers["user-agent"].startswith("leaklens/")
    assert req.url.params["truncateResponse"] == "false"


def test_account_429_retry_after_then_unknown_and_dedup() -> None:
    calls: list[int] = []
    slept: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(429, headers={"Retry-After": "7"})

    checker = AccountChecker(_client(handler), sleep=slept.append, min_interval=0)
    assert checker.check("a@example.com").status == BreachStatus.UNKNOWN
    assert slept == [7.0] and len(calls) == 2
    assert "429" in checker.errors[0]
    assert checker.check("b@example.com").status == BreachStatus.UNKNOWN
    assert len(calls) == 2  # circuit breaker


def test_account_timeout_is_unknown() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    checker = AccountChecker(_client(boom), min_interval=0)
    assert checker.check("a@example.com").status == BreachStatus.UNKNOWN


def test_each_email_is_asked_once_and_throttled() -> None:
    calls: list[int] = []
    slept: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, json=XON_EMPTY)

    clock = iter([0.0, 0.0, 0.1, 0.7])
    checker = AccountChecker(_client(handler), sleep=slept.append, clock=lambda: next(clock))
    checker.check("a@example.com")
    checker.check("A@Example.com")
    checker.check("b@example.com")
    assert len(calls) == 2 and slept and slept[0] == pytest.approx(0.5)


def test_normalize_email() -> None:
    assert normalize_email("test%40example.com") == "test@example.com"
    assert normalize_email(" <Alice@Gmail.COM> ") == "alice@gmail.com"
    assert normalize_email("postgres") is None
    assert normalize_email("1234+dev@users.noreply.github.com") is None
    assert normalize_email("dev@example.invalid") is None


def test_mask_email_and_free_text() -> None:
    assert mask_email("alice.smith@gmail.com") == "al***@gmail.com"
    assert mask_email("bob@x.org") == "b***@x.org"
    text = "postgres://alice.smith%40corp.example.com:pw@db and Alice <alice@corp.example.com>"
    masked = mask_emails(text)
    assert "alice.smith" not in masked and "alice@" not in masked
    assert "al***@corp.example.com" in masked
    assert mask_emails("git@github.com:org/repo.git") == "git@github.com:org/repo.git"
    pw = "S3cret" + "!pw"  # built at runtime: no literal credential in the repository
    line = f"URL=postgres://test%40example.com:{pw}@db:5432/app"
    i = line.index(pw)
    assert redact_line(line, [(i, i + 9)]) == "URL=postgres://te***@example.com:S3****@db:5432/app"


# ------------------------------------------------------------------ scanner integration


def _account_handler(found_emails: set[str], pw_found: dict[str, int] | None = None,
                     sent: list[str] | None = None):  # type: ignore[no-untyped-def]
    pw_handler = _range_handler(pw_found or {})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.pwnedpasswords.com":
            return pw_handler(request)
        email = request.url.params.get("email", "")
        if sent is not None:
            sent.append(email)
        return httpx.Response(200, json=XON_FOUND if email in found_emails else XON_EMPTY)

    return handler


@requires_git
def test_account_breach_raises_severity_one_level_with_reasons(make_repo) -> None:
    repo = make_repo()
    pw = fakes.password(random.Random(21))
    commit_file(repo, "db.env", f"DATABASE_URL=mysql://alice.smith%40corp.example.com:{pw}@db/app\n",
                "db")
    base = scan_target(str(repo))
    [plain] = base.findings
    sent: list[str] = []
    result = scan_target(
        str(repo), options=ScanOptions(check_account_breach=True),
        http_client=_client(_account_handler({"alice.smith@corp.example.com"}, sent=sent)),
    )
    [f] = result.findings
    assert sent == ["alice.smith@corp.example.com"]
    assert f.account_breach_status == BreachStatus.FOUND
    assert f.severity == plain.severity.raised(1)
    assert f.breached_accounts == ["al***@corp.example.com"]
    assert f.account_breaches == ["BigShop", "OldForum"]  # password-leaking breach first
    assert "BREACHED ACCOUNT: al***@corp.example.com appears in 2 breach(es)" in f.impact
    reasons = " ".join(f.breach_reasons)
    assert "ACCOUNT BREACHED" in reasons and "BigShop (2021: Passwords" in reasons
    assert "1 of these breaches leaked passwords" in reasons
    assert f.risk_factors["breach_live"] == 15
    assert result.summary.breached_accounts == 1
    assert result.settings["account_requests"] == 1


@requires_git
def test_same_secret_in_two_files_keeps_each_files_own_account(make_repo) -> None:
    """Regression: accounts were keyed by fingerprint only, so a finding in one file
    inherited the breached account found next to the same password in another file."""
    repo = make_repo()
    pw = fakes.password(random.Random(23))
    commit_file(repo, "a.env", f"DATABASE_URL=mysql://alice.smith%40corp.example.com:{pw}@db/a\n",
                "a")
    commit_file(repo, "b.env", f"DATABASE_URL=mysql://bob.jones%40corp.example.com:{pw}@db/b\n",
                "b")
    base = scan_target(str(repo))
    assert len({f.fingerprint for f in base.findings}) == 1  # same secret ...
    assert sorted(f.file for f in base.findings) == ["a.env", "b.env"]  # ... two findings
    plain = {f.file: f for f in base.findings}
    sent: list[str] = []
    result = scan_target(
        str(repo), options=ScanOptions(check_account_breach=True),
        http_client=_client(_account_handler({"alice.smith@corp.example.com"}, sent=sent)),
    )
    by_file = {f.file: f for f in result.findings}
    a, b = by_file["a.env"], by_file["b.env"]
    assert sorted(sent) == ["alice.smith@corp.example.com", "bob.jones@corp.example.com"]
    assert a.account_breach_status == BreachStatus.FOUND
    assert a.breached_accounts == ["al***@corp.example.com"]
    assert a.severity == plain["a.env"].severity.raised(1)
    assert b.account_breach_status == BreachStatus.NOT_FOUND
    assert b.breached_accounts == [] and b.account_breaches == []
    assert b.severity == plain["b.env"].severity
    assert "al***" not in " ".join(b.breach_reasons) and "BREACHED ACCOUNT" not in b.impact
    assert result.summary.breached_accounts == 1


@requires_git
def test_no_email_leaves_the_machine_without_the_flag(make_repo) -> None:
    repo = make_repo()
    commit_file(repo, "db.env",
                f"DATABASE_URL=mysql://alice%40corp.example.com:{fakes.password(random.Random(2))}"
                "@db/app\n", "db")
    sent: list[str] = []
    result = scan_target(
        str(repo), options=ScanOptions(check_breach=True),
        http_client=_client(_account_handler({"alice@corp.example.com"}, sent=sent)),
    )
    assert sent == [] and result.findings[0].account_breach_status == BreachStatus.UNKNOWN


@requires_git
def test_include_authors_checks_committer_email(make_repo) -> None:
    repo = make_repo()
    (repo / "app.cfg").write_text(f"password = {fakes.password(random.Random(31))}\n",
                                  encoding="utf-8")
    git(repo, "add", "app.cfg")
    git(repo, "commit", "-q", "-m", "cfg", "--author=Bob Builder <bob.builder@corp.example.com>")
    sent: list[str] = []
    handler = _account_handler({"bob.builder@corp.example.com"}, sent=sent)
    without = scan_target(str(repo), options=ScanOptions(check_account_breach=True),
                          http_client=_client(handler))
    assert sent == [] and without.findings[0].account_breach_status == BreachStatus.UNKNOWN
    result = scan_target(
        str(repo), options=ScanOptions(check_account_breach=True, include_authors=True),
        http_client=_client(handler),
    )
    [f] = result.findings
    assert sent == ["bob.builder@corp.example.com"]
    assert f.account_breach_status == BreachStatus.FOUND
    assert f.breached_accounts == ["bo***@corp.example.com"]


@requires_git
def test_password_breach_reasons_count_and_reports_never_leak(make_repo, tmp_path: Path) -> None:
    repo = make_repo()
    pw = fakes.password(random.Random(41))
    email = "carol.white@corp.example.com"
    commit_file(repo, "db.env", f"DB=postgres://{email.replace('@', '%40')}:{pw}@db/app\n", "db")
    result = scan_target(
        str(repo), options=ScanOptions(check_breach=True, check_account_breach=True),
        http_client=_client(_account_handler({email}, {pw: 4321})),
    )
    [f] = result.findings
    assert f.breach_status == BreachStatus.FOUND and f.breach_count == 4321
    assert f.severity == Severity.CRITICAL and f.breach_source == "api"
    assert "(4,321 times)" in f.impact
    assert f.breach_reasons[0].startswith("PASSWORD BREACHED: this exact password appears 4,321")
    out = write_reports(result, tmp_path / "r",
                        ["json", "html", "sarif", "defectdojo", "junit", "codequality"])
    for path in out:
        text = path.read_text(encoding="utf-8")
        assert_no_leak(text, pw)
        assert email not in text and email.replace("@", "%40") not in text, path.name
        assert _sha1(pw) not in text and _sha1(pw)[:5] not in text, path.name
    data = json.loads((tmp_path / "r" / "repo.json").read_text(encoding="utf-8"))
    assert data["summary"]["breached"] == 1 and data["summary"]["breached_accounts"] == 1
    dd = json.loads((tmp_path / "r" / "repo.defectdojo.json").read_text(encoding="utf-8"))
    item = dd["findings"][0]
    assert {"breached", "account-breached"} <= set(item["tags"])
    assert "PASSWORD BREACHED" in item["severity_justification"]
    html = (tmp_path / "r" / "repo.html").read_text(encoding="utf-8")
    assert "Breach intelligence: why this matters" in html and "BigShop" in html


@requires_git
def test_offline_db_scan_end_to_end(make_repo, tmp_path: Path) -> None:
    repo = make_repo()
    pw = fakes.password(random.Random(51))
    commit_file(repo, "app.cfg", f"password = {pw}\n", "cfg")
    corpus = _corpus(tmp_path, {pw: 12}, crlf=True, lower=False)

    def boom(request: httpx.Request) -> httpx.Response:
        raise AssertionError("network used with --breach-db")

    result = scan_target(str(repo), options=ScanOptions(breach_db=corpus),
                         http_client=_client(boom))
    [f] = result.findings
    assert (f.breach_status, f.breach_count, f.breach_source) == (
        BreachStatus.FOUND, 12, "offline-db")
    assert result.settings["breach_source"] == "offline-db"
    assert result.settings["breach_requests"] == 0
    assert "offline Pwned Passwords database" in f.breach_reasons[0]


@requires_git
def test_offline_network_keeps_scanning_with_reason(make_repo) -> None:
    repo = make_repo()
    commit_file(repo, "app.cfg", f"password = {fakes.password(random.Random(61))}\n", "cfg")

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no network", request=request)

    result = scan_target(str(repo), options=ScanOptions(check_breach=True),
                         http_client=_client(boom))
    [f] = result.findings
    assert f.breach_status == BreachStatus.UNKNOWN
    assert "could not complete" in f.breach_reasons[0]
    assert result.errors


def test_cli_breach_flags_validate(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from leaklens.cli import app

    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(tmp_path), "--include-authors", "--no-git"])
    assert res.exit_code == 2 and "--check-account-breach" in res.output
    res = runner.invoke(app, ["scan", str(tmp_path), "--breach-db", str(tmp_path / "no.txt"),
                              "--no-git"])
    assert res.exit_code == 2 and "no such file" in res.output
    res = runner.invoke(app, ["scan", str(tmp_path), "--no-git", "--check-account-breach",
                              "-f", "json", "-o", str(tmp_path / "o"), "--fail-on", "none"])
    assert res.exit_code == 0 and "sends e-mail addresses" in res.output
