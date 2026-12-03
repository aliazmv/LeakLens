"""HTML report integration for baseline mode.

Author/Owner: Lala Maharramli (Team Lead / UX, Dashboard & Documentation)

Checks the new "New / Baselined" counters, the state badge, the filter control and that
no full secret reaches the markup (including ``data-*`` attributes and the inline script).
"""

from __future__ import annotations

import re

import pytest

from leaklens import baseline as bl
from leaklens import fakes
from leaklens.baseline import Baseline
from leaklens.masking import mask_secret
from leaklens.reporting.html_report import render_html
from leaklens.scanner import Scanner, ScanOptions
from tests.conftest import assert_no_leak, commit_file, requires_git


@pytest.fixture
def baselined_report(make_repo) -> tuple[str, str, str]:
    """HTML of a scan where app.py is baselined and other.py is new."""
    repo = make_repo("html")
    first = fakes.make("github-pat", seed=81)
    second = fakes.make("slack-webhook", seed=82)
    commit_file(repo, "app.py", f'TOKEN = "{first}"\n', "a")
    commit_file(repo, "other.py", f'URL = "{second}"\n', "b")
    plain = Scanner().scan(str(repo))
    entries = [bl.adopt(f) for f in plain.findings if f.file == "app.py"]
    result = Scanner(options=ScanOptions(baseline=Baseline(entries=entries))).scan(str(repo))
    return render_html(result), first, second


@requires_git
def test_html_shows_new_and_baselined_counters(baselined_report) -> None:
    html, _, _ = baselined_report
    new = re.search(r'New \(not baselined\)</div><div class="value">(\d+)</div>', html)
    base = re.search(r'Baselined</div><div class="value">(\d+)</div>', html)
    assert new and new.group(1) == "1"
    assert base and base.group(1) == "1"


@requires_git
def test_html_marks_the_baselined_row_and_the_filter(baselined_report) -> None:
    html, _, _ = baselined_report
    assert 'id="baselined"' in html
    assert html.count('data-baselined="true"') == 1
    assert html.count('data-baselined="false"') == 1
    assert '<span class="chip base">baselined</span>' in html
    assert "<dt>Baseline</dt>" in html


@requires_git
def test_html_without_a_baseline_keeps_the_original_layout(make_repo) -> None:
    repo = make_repo("plain")
    commit_file(repo, "app.py", f'TOKEN = "{fakes.make("github-pat", seed=83)}"\n', "a")
    html = render_html(Scanner().scan(str(repo)))
    assert 'id="baselined"' not in html
    assert "New (not baselined)" not in html
    assert 'data-baselined="false"' in html


@requires_git
def test_html_never_contains_a_full_secret(baselined_report) -> None:
    html, first, second = baselined_report
    assert_no_leak(html, first)
    assert_no_leak(html, second)

    script = html.split("<script>", 1)[1].split("</script>", 1)[0]
    attributes = " ".join(re.findall(r'data-[a-z-]+="([^"]*)"', html))
    for masked in (mask_secret(first), mask_secret(second)):
        assert masked not in script
        assert masked not in attributes
