"""Tests for breach / OSV / verification modules (fully offline via MockTransport).

Author/Owner: Khayyam Sharbatli (Entropy & Quality Engineer)
"""

from __future__ import annotations

import hashlib
import json
import random

import httpx

from leaklens import fakes
from leaklens.intel.breach import BreachChecker, sha1_prefix_suffix
from leaklens.intel.osv import OSVClient, parse_manifests
from leaklens.intel.verify import Verifier
from leaklens.models import BreachStatus, Severity, VerificationStatus
from leaklens.scanner import ScanOptions, scan_target
from tests.conftest import commit_file, requires_git


def _client(handler) -> httpx.Client:  # type: ignore[no-untyped-def]
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_hibp_sends_only_prefix_and_parses_padding() -> None:
    pw = fakes.password(random.Random(1))
    prefix, suffix = sha1_prefix_suffix(pw)
    full = hashlib.sha1(pw.encode(), usedforsecurity=False).hexdigest().upper()
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        body = f"{suffix}:42\r\n{'0' * 35}:0\r\nABCDEF0123456789ABCDEF0123456789ABC:3"
        return httpx.Response(200, text=body)

    checker = BreachChecker(_client(handler))
    assert checker.check(pw) == BreachStatus.FOUND
    assert checker.check(pw) == BreachStatus.FOUND  # cached
    assert len(seen) == 1
    assert seen[0].endswith(f"/range/{prefix}")
    assert full not in seen[0] and pw not in seen[0]


def test_hibp_not_found_and_offline() -> None:
    ok = BreachChecker(_client(lambda r: httpx.Response(200, text="00000:1")))
    assert ok.check("Wint3r2024!abcd") == BreachStatus.NOT_FOUND

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    off = BreachChecker(_client(boom))
    assert off.check("a") == BreachStatus.UNKNOWN
    assert off.check("b") == BreachStatus.UNKNOWN
    assert off.requests == 1  # circuit breaker
    assert off.errors and "unknown" in off.errors[0]


def test_osv_parse_and_query() -> None:
    files = [
        ("requirements.txt", "django==3.2.0\nrequests>=2.0\nflask[async]==2.0.1  # pinned\n"),
        ("web/package.json", json.dumps({"dependencies": {"lodash": "^4.17.15", "x": "latest"}})),
        ("README.md", "django==1.0"),
    ]
    deps = parse_manifests(files)
    assert {(d.ecosystem, d.name, d.version) for d in deps} == {
        ("PyPI", "django", "3.2.0"),
        ("PyPI", "flask", "2.0.1"),
        ("npm", "lodash", "4.17.15"),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        queries = json.loads(request.content)["queries"]
        results = [
            {"vulns": [{"id": "GHSA-test-0001"}]} if q["package"]["name"] == "django" else {}
            for q in queries
        ]
        return httpx.Response(200, json={"results": results})

    adv = OSVClient(_client(handler)).query(deps)
    assert [(a.package, a.vuln_ids) for a in adv] == [("django", ["GHSA-test-0001"])]

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    client = OSVClient(_client(boom))
    assert client.query(deps) == [] and client.errors


def test_verifier_dispatch() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(401)
        if request.url.host == "slack.com":
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200)

    v = Verifier(_client(handler))
    gh = fakes.make("github-pat")
    assert v.verify("github-pat", "fp1", gh) == VerificationStatus.INVALID
    assert v.verify("slack-token", "fp2", "x") == VerificationStatus.LIVE
    assert v.verify("stripe-live-secret-key", "fp3", "x") == VerificationStatus.LIVE
    assert v.verify("jwt", "fp4", "x") == VerificationStatus.UNSUPPORTED


@requires_git
def test_scanner_enrichment_raises_severity(make_repo) -> None:
    repo = make_repo()
    pw = fakes.password(random.Random(5))
    gh = fakes.make("github-pat", seed=99)
    commit_file(repo, "config.yml", f"password: {pw}\n", "pw")
    commit_file(repo, "ci.py", f'T = "{gh}"\n', "tok")
    commit_file(repo, "requirements.txt", "django==3.2.0\n", "deps")
    _, suffix = sha1_prefix_suffix(pw)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.pwnedpasswords.com":
            return httpx.Response(200, text=f"{suffix}:7")
        if request.url.host == "api.github.com":
            return httpx.Response(200, json={"login": "x"})
        if request.url.host == "api.osv.dev":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "PYSEC-1"}]}]})
        return httpx.Response(404)

    opts = ScanOptions(check_breach=True, verify=True, check_osv=True)
    result = scan_target(str(repo), options=opts, http_client=_client(handler))
    by = {f.rule_id: f for f in result.findings}
    pwf = by["generic-password"]
    assert pwf.breach_status == BreachStatus.FOUND and pwf.severity == Severity.CRITICAL
    assert "BREACHED" in pwf.impact
    ghf = by["github-pat"]
    assert ghf.verification == VerificationStatus.LIVE and "VERIFIED LIVE" in ghf.impact
    assert [a.package for a in result.dependency_advisories] == ["django"]
    assert result.summary.breached == 1 and result.summary.verified_live == 1


@requires_git
def test_scanner_offline_degrades_gracefully(make_repo) -> None:
    repo = make_repo()
    commit_file(repo, "config.yml", f"password: {fakes.password(random.Random(6))}\n", "pw")

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no network", request=request)

    result = scan_target(
        str(repo), options=ScanOptions(check_breach=True), http_client=_client(boom)
    )
    [f] = result.findings
    assert f.breach_status == BreachStatus.UNKNOWN
    assert any("HIBP" in e for e in result.errors)
