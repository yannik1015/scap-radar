import re
from datetime import UTC

import pytest

from scapradar.ingest import (
    ScanParseError,
    find_result_files,
    parse_folder,
    parse_scan,
)


def _copy_with_start_time(corpus_dir, tmp_path, name, start_time):
    """Copy one fixture into tmp_path with its TestResult start-time replaced."""
    text = (corpus_dir / name).read_text(encoding="utf-8")
    old = re.search(r'start-time="[^"]*"', text).group(0)
    out = tmp_path / name
    out.write_text(text.replace(old, f'start-time="{start_time}"', 1), encoding="utf-8")
    return out


def test_finds_all_result_files(corpus_dir):
    assert len(find_result_files(corpus_dir)) == 8


def test_all_files_parse(records):
    assert len(records) == 8


def test_html_reports_are_linked(records):
    assert all(rec.html_report is not None for rec in records)


def test_echo_has_two_scans_on_different_days(records):
    echo = [rec for rec in records if rec.target.startswith("echo")]
    assert len(echo) == 2
    assert echo[0].scan_time.date() != echo[1].scan_time.date()


def test_severity_and_results_are_populated(records):
    rule = next(iter(records[0].rules.values()))
    assert rule.title
    assert rule.severity in {"high", "medium", "low", "info", "unknown"}
    assert rule.result


def test_excluded_results_are_not_counted(records):
    for rec in records:
        counted_results = {rule.result for rule in rec.counted_rules}
        assert "notselected" not in counted_results
        assert "notapplicable" not in counted_results


def test_parsing_is_deterministic(corpus_dir):
    name = "20261205-echo-cis-results.xml"
    a = parse_scan(corpus_dir / name)
    b = parse_scan(corpus_dir / name)
    assert a.rules == b.rules


# --- start-time robustness (XSD-valid stamps that could break aggregation) ---

def test_naive_start_time_is_assumed_utc(corpus_dir, tmp_path):
    # XSD dateTime without a UTC offset: must not produce a naive datetime,
    # comparing naive and aware times would crash the whole run.
    f = _copy_with_start_time(
        corpus_dir, tmp_path, "20261205-alpha-cis-results.xml", "2026-12-05T20:35:20"
    )
    rec = parse_scan(f)
    assert rec.scan_time.tzinfo is UTC


def test_mixed_naive_and_aware_times_still_parse(corpus_dir, tmp_path):
    for p in corpus_dir.glob("*-results.xml"):
        (tmp_path / p.name).write_bytes(p.read_bytes())
    _copy_with_start_time(
        corpus_dir, tmp_path, "20261205-alpha-cis-results.xml", "2026-12-05T20:35:20"
    )
    records = parse_folder(tmp_path)  # used to die in the naive/aware sort
    assert len(records) == 8
    assert all(r.scan_time.tzinfo is not None for r in records)


def test_unparseable_start_time_skips_the_file(corpus_dir, tmp_path):
    # An invalid stamp must become a ScanParseError (per-file skip), not an
    # uncaught ValueError. Out-of-range components are rejected by every
    # supported Python, so this stays deterministic across versions.
    f = _copy_with_start_time(
        corpus_dir, tmp_path, "20261205-alpha-cis-results.xml", "2026-13-05T20:35:20+01:00"
    )
    with pytest.raises(ScanParseError):
        parse_scan(f)


def test_end_of_day_start_time_never_crashes(corpus_dir, tmp_path):
    # XSD-valid end-of-day 24:00:00: newer Pythons roll it over to midnight of
    # the next day, older ones reject it - either way it must be an aware result
    # or a per-file skip, never an uncaught ValueError killing the whole run.
    f = _copy_with_start_time(
        corpus_dir, tmp_path, "20261205-alpha-cis-results.xml", "2026-12-05T24:00:00+01:00"
    )
    try:
        rec = parse_scan(f)
    except ScanParseError:
        pass
    else:
        assert rec.scan_time.tzinfo is not None
