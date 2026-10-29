"""
acceptance_v6/test_j1_real_profile.py — Acceptance tests for J1: profiler rewrite on real psutil.

Tests:
(a) REAL psutil, no fakes: run main(argv=["--local-selftest","--profile","--no-hash"])
    and assert process_samples >= 1, pass_1 wall > 0.005s, and the
    profile_pass_1_cumulative section contains an entry for collect.
(b) assert that after the selftest, psutil.process_iter and psutil.Process are the
    original objects (identity check against references taken before the run).
(c) output contains no path separators in profile sections and exits 2 without --local-selftest.
(d) no names starting "_wrap_psutil" remain in tools/live_selftest.py (grep-style assertion).
"""

from __future__ import annotations

from pathlib import Path
import re
import sys
import psutil
import pytest

from tools.live_selftest import main


def test_j1_real_psutil_collection_and_profile(capsys):
    """
    (a) REAL psutil, no fakes:
    assert process_samples >= 1, pass_1 wall > 0.005s,
    and the profile_pass_1_cumulative section contains an entry for collect.
    """
    rc = main(
        argv=["--local-selftest", "--profile", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    # 1. process_samples >= 1
    m_samples = re.search(r"process_samples:\s*(\d+)", out)
    assert m_samples is not None, f"Expected process_samples line in output:\n{out}"
    samples_count = int(m_samples.group(1))
    assert samples_count >= 1, f"Expected process_samples >= 1 on real Windows, got {samples_count}"

    # 2. pass_1 wall > 0.005s
    m_p1 = re.search(r"process_pass_1:\s*wall=([0-9.]+)s", out)
    assert m_p1 is not None, f"Expected process_pass_1 wall line in output:\n{out}"
    pass_1_wall = float(m_p1.group(1))
    assert pass_1_wall > 0.005, f"Expected pass_1 wall > 0.005s on real collection, got {pass_1_wall}s"

    # 3. profile_pass_1_cumulative section contains an entry for collect
    assert "profile_pass_1_cumulative:" in out, f"Missing profile_pass_1_cumulative: in output:\n{out}"
    # Extract lines in profile_pass_1_cumulative up to the next heading
    cum_section = out.split("profile_pass_1_cumulative:")[1]
    # Next heading could be profile_pass_1_tottime or similar
    end_pos = min(
        [cum_section.find(h) for h in ["profile_pass_1_tottime:", "psutil_native_calls_pass_1:", "phases:"] if cum_section.find(h) != -1]
        or [len(cum_section)]
    )
    section_text = cum_section[:end_pos]
    assert "collect" in section_text, f"Expected an entry for 'collect' in profile_pass_1_cumulative:\n{section_text}"


def test_j1_psutil_objects_not_mutated():
    """
    (b) Assert that after the selftest, psutil.process_iter and psutil.Process
    are the original objects (identity check against references taken before the run).
    """
    orig_iter = psutil.process_iter
    orig_proc = psutil.Process

    rc = main(
        argv=["--local-selftest", "--profile", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0

    assert psutil.process_iter is orig_iter, "psutil.process_iter was mutated or wrapped by selftest"
    assert psutil.Process is orig_proc, "psutil.Process was mutated or wrapped by selftest"


def test_j1_no_path_separators_in_profile_sections_and_refusal(capsys):
    """
    (c) Output contains no path separators in profile sections and exits 2 without --local-selftest.
    """
    # Exits 2 without --local-selftest
    with pytest.raises(SystemExit) as excinfo:
        main(argv=["--profile"])
    assert excinfo.value.code == 2

    # Check path separators
    rc = main(
        argv=["--local-selftest", "--profile", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    profile_headers = [
        "profile_pass_1_cumulative:",
        "profile_pass_1_tottime:",
        "psutil_native_calls_pass_1:",
        "profile_pass_2_cumulative:",
        "profile_pass_2_tottime:",
        "psutil_native_calls_pass_2:",
    ]
    for header in profile_headers:
        assert header in out, f"Expected header '{header}' in output"

    # Verify no path separators in profile lines
    lines = out.splitlines()
    in_profile = False
    for line in lines:
        if any(line.strip().startswith(h) for h in profile_headers):
            in_profile = True
            continue
        elif line.startswith("===") or line.startswith("phases:") or line.startswith("drop_reasons:"):
            in_profile = False

        if in_profile and line.strip():
            assert "/" not in line, f"Path separator '/' leaked in profile line: {line}"
            assert "\\" not in line, f"Path separator '\\' leaked in profile line: {line}"


def test_j1_no_wrap_psutil_in_live_selftest():
    """
    (d) No names starting "_wrap_psutil" remain in tools/live_selftest.py (grep-style assertion).
    """
    selftest_path = Path(__file__).resolve().parent.parent / "tools" / "live_selftest.py"
    content = selftest_path.read_text(encoding="utf-8")
    matches = re.findall(r"\b_wrap_psutil\w*", content)
    assert len(matches) == 0, f"Found prohibited '_wrap_psutil*' names in tools/live_selftest.py: {matches}"
