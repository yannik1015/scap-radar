import pytest
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from scapradar.aggregate import (
    all_tests,
    build_failures_data,
    build_host_data,
    build_report_data,
    group_records,
    host_page_name,
    latest_per_host,
    result_rows,
    rule_anchor,
    rule_failures,
    rule_overview,
    superseded_scans,
    top_failed_rules,
    top_severe_failures,
    unique_host_page_names,
)
from scapradar.model import ScanRecord


def test_records_group_by_benchmark_and_profile(records):
    assert set(group_records(records)) == {
        (
            "xccdf_org.ssgproject.content_benchmark_DEBIAN-12",
            "xccdf_org.ssgproject.content_profile_cis_level1_server",
        ),
        (
            "xccdf_org.ssgproject.content_benchmark_DEBIAN-13",
            "xccdf_org.ssgproject.content_profile_cis_level1_server",
        ),
    }


def test_report_has_one_section_per_group(records, corpus_dir):
    data = build_report_data(records, corpus_dir)
    assert len(data["groups"]) == 2
    # echo was scanned twice; only the latest scan is aggregated
    assert len(data["mixed"]["scans"]) == 7
    assert data["used_scans"] == 7 and data["scan_count"] == 8


def test_history_series_keeps_every_scan_sorted_by_time(records, corpus_dir):
    data = build_report_data(records, corpus_dir)
    debian12, debian13 = data["groups"]
    assert debian12["has_history"] and not debian13["has_history"]
    assert sum(len(s["points"]) for s in debian12["history"]) == 7  # incl. superseded
    echo = next(s for s in debian12["history"] if s["target"].split(".")[0] == "echo")
    assert len(echo["points"]) == 2
    times = [p["t"] for p in echo["points"]]
    assert times == sorted(times)
    assert all(p["fail"] + p["pass"] > 0 for p in echo["points"])
    # history is independent of the latest_only dedup
    dedup_off = build_report_data(records, corpus_dir, latest_only=False)
    assert dedup_off["groups"][0]["has_history"]


def test_history_aggregate_one_point_per_day(records, corpus_dir):
    data = build_report_data(records, corpus_dir)
    debian12, debian13 = data["groups"]
    points = debian12["history_aggregate"]
    assert [p["day"] for p in points] == ["2026-12-02", "2026-12-05"]
    assert [p["hosts"] for p in points] == [1, 6]  # scans on that day
    # only echo on day one: its counts match its single scan
    assert points[0]["fail"] == next(
        r.fail_count for r in records if r.scan_time.date().isoformat() == "2026-12-02"
        and r.benchmark_id.endswith("DEBIAN-12")
    )
    assert all(0 < p["fail_ratio"] <= 100 for p in points)
    assert len(debian13["history_aggregate"]) == 1


def test_latest_per_host_keeps_newest_scan(records, corpus_dir):
    active = latest_per_host(records)
    assert len(active) == 7
    echo = [r for r in active if r.target.split(".")[0] == "echo"]
    assert len(echo) == 1
    assert echo[0].scan_time.strftime("%Y%m%d") == "20261205"
    superseded = superseded_scans(records, active, corpus_dir)
    assert len(superseded) == 1
    assert superseded[0]["target"].split(".")[0] == "echo"
    assert superseded[0]["scan_time"].startswith("2026-12-02")
    assert superseded[0]["html_link"]  # links work in the older-scans table too


def test_latest_only_false_keeps_every_scan(records, corpus_dir):
    data = build_report_data(records, corpus_dir, latest_only=False)
    assert len(data["mixed"]["scans"]) == 8
    assert all(not g["superseded"] for g in data["groups"])
    assert data["mixed"]["summary"]["fail"] > 0


def test_mixed_ranking_sorted_by_fail_ratio(records, corpus_dir):
    ratios = [row["fail_ratio"] for row in
              build_report_data(records, corpus_dir)["mixed"]["scans"]]
    assert ratios == sorted(ratios, reverse=True)


def test_severity_totals_match_row_fail_counts(records, corpus_dir):
    for group in build_report_data(records, corpus_dir)["groups"]:
        assert sum(group["severity_totals"].values()) == sum(
            row["fail"] for row in group["scans"]
        )


def test_summary_totals(records, corpus_dir):
    data = build_report_data(records, corpus_dir)
    for group in data["groups"]:
        assert group["summary"]["scans"] == len(group["scans"])
    mixed = data["mixed"]["summary"]
    assert (mixed["hosts"], mixed["scans"]) == (7, 7)
    assert mixed["fail"] == sum(g["summary"]["fail"] for g in data["groups"])
    assert mixed["high_severity_fails"] >= 0


def test_top_failed_rules_are_sorted_and_shared_across_scans(records):
    rows = top_failed_rules(records)
    counts = [row["fail_count"] for row in rows]
    assert counts == sorted(counts, reverse=True)
    # bravo + both echo scans share the same content and results,
    # so some rules must have failed in at least 3 scans.
    assert counts[0] >= 3


SEVERITIES = ("high", "medium", "low", "info", "unknown")


def test_top_severe_failures_sorted_by_severity_first(records):
    rows = top_severe_failures(records)
    ranks = [SEVERITIES.index(row["severity"]) for row in rows]
    assert ranks == sorted(ranks)
    for i in range(len(rows) - 1):
        if rows[i]["severity"] == rows[i + 1]["severity"]:
            assert rows[i]["fail_count"] >= rows[i + 1]["fail_count"]


def test_all_tests_covers_every_rule_and_matches_fail_totals(records, corpus_dir):
    for _key, recs in group_records(records).items():
        tests = all_tests(recs)
        rule_ids: set[str] = set()
        for rec in recs:
            rule_ids.update(rec.rules)
        assert len(tests) == len(rule_ids)
        assert sum(t["fail"] for t in tests) == sum(r.fail_count for r in recs)


def test_all_tests_result_badge_is_single_or_mixed(records):
    recs = group_records(records)[
        (
            "xccdf_org.ssgproject.content_benchmark_DEBIAN-12",
            "xccdf_org.ssgproject.content_profile_cis_level1_server",
        )
    ]
    known = {
        "pass", "fail", "notchecked", "notselected", "notapplicable",
        "error", "unknown", "mixed",
    }
    for test in all_tests(recs):
        assert test["result"] in known
        # disagreement between scans must carry an explanatory detail
        assert bool(test["detail"]) == (test["result"] == "mixed")


def test_result_rows_match_summary_totals_and_percentages(records, corpus_dir):
    for group in build_report_data(records, corpus_dir)["groups"]:
        rows = {row["result"]: row for row in group["result_rows"]}
        assert rows["fail"]["count"] == group["summary"]["fail"]
        assert rows["pass"]["count"] == group["summary"]["pass"]
        assert 99.0 <= sum(r["percent"] for r in group["result_rows"]) <= 101.0
    assert result_rows([]) == []


def test_severity_rows_counts_match_totals(records, corpus_dir):
    for group in build_report_data(records, corpus_dir)["groups"]:
        assert sum(r["count"] for r in group["severity_rows"]) == sum(
            group["severity_totals"].values()
        )
        assert 99.0 <= sum(r["percent"] for r in group["severity_rows"]) <= 101.0


def test_host_page_name_is_filename_safe():
    assert host_page_name("echo.example.invalid") == "host-echo-example-invalid.html"
    assert host_page_name("Echo.Example.INVALID") == host_page_name("echo.example.invalid")


# --- slug collisions must not merge or overwrite host pages (security review F2) ---

def test_colliding_host_slugs_get_distinct_pages():
    targets = ["web-1.example.invalid", "web.1.example.invalid", "echo.example.invalid"]
    names = unique_host_page_names(targets)
    # un-collided slug keeps the clean name; colliding ones get a hash suffix
    assert names["echo.example.invalid"] == "host-echo-example-invalid.html"
    assert names["web-1.example.invalid"].startswith("host-web-1-example-invalid-")
    assert len(set(names.values())) == len(names)
    # deterministic regardless of input order
    assert names == unique_host_page_names(reversed(targets))


def test_corpus_host_page_names_do_not_collide(records):
    names = unique_host_page_names(r.target for r in records)
    assert len(names) == 7 and len(set(names.values())) == 7


def test_scan_row_links_stay_distinct_for_colliding_slugs(tmp_path):
    when = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
    recs = [
        ScanRecord(source_file=Path(f"scan{i}-results.xml"), html_report=None,
                   target=target, scan_time=when, benchmark_id="b", profile_id="p")
        for i, target in enumerate(("web-1.example.invalid", "web.1.example.invalid"))
    ]
    data = build_report_data(recs, tmp_path)
    links = [row["host_link"] for row in data["groups"][0]["scans"]]
    assert len(links) == 2 and len(set(links)) == 2


def test_host_data_is_scoped_to_one_host(records, corpus_dir):
    data = build_host_data(records, corpus_dir, "echo.example.invalid")
    assert data["page"] == "host" and data["target"] == "echo.example.invalid"
    assert data["scan_count"] == 2 and data["used_scans"] == 1  # newest counts only
    assert len(data["groups"]) == 1  # only scanned under DEBIAN-12
    group = data["groups"][0]
    assert all(row["target"] == "echo.example.invalid" for row in group["scans"])
    assert [row["scan_time"] for row in group["scans"]] == ["2026-12-05T19:35+00:00"]
    assert [row["scan_time"] for row in group["superseded"]] == ["2026-12-02T22:28+00:00"]
    assert group["summary"]["hosts"] == 1 and group["summary"]["scans"] == 1
    assert group["latest_time"] == "2026-12-05T19:35+00:00"
    assert group["top_failures"] and group["rule_overview"]["groups"]


def test_host_data_carries_per_host_history(records, corpus_dir):
    data = build_host_data(records, corpus_dir, "echo.example.invalid")
    group = data["groups"][0]
    assert group["has_history"]
    assert [p["day"] for p in group["history_aggregate"]] == ["2026-12-02", "2026-12-05"]
    assert all(p["hosts"] == 1 for p in group["history_aggregate"])
    assert [s["target"] for s in group["history"]] == ["echo.example.invalid"]
    single = build_host_data(records, corpus_dir, "golf.example.invalid")
    assert not single["groups"][0]["has_history"]


def test_host_data_rule_details_are_host_scoped(records, corpus_dir):
    host = build_host_data(records, corpus_dir, "charlie.example.invalid")
    overview = build_report_data(records, corpus_dir)
    assert set(host["rule_details"]) < set(overview["rule_details"])
    assert host["rule_details"]  # DEBIAN-13 rules only, not the DEBIAN-12 ones


def test_host_data_all_scans_mode(records, corpus_dir):
    data = build_host_data(
        records, corpus_dir, "echo.example.invalid", latest_only=False
    )
    assert data["used_scans"] == 2 and data["groups"][0]["superseded"] == []
    assert data["groups"][0]["summary"]["scans"] == 2


def test_host_data_unknown_host_raises(records, corpus_dir):
    with pytest.raises(ValueError):
        build_host_data(records, corpus_dir, "does-not-exist.invalid")


def test_rule_anchor_prefix_is_stable():
    # app.js hardcodes this prefix when building modal links
    assert rule_anchor("xccdf_org.ssgproject.content_rule_x") == (
        "rule-xccdf_org.ssgproject.content_rule_x"
    )


def test_rule_failures_lists_failing_hosts_once_each(records, corpus_dir):
    data = build_failures_data(records, corpus_dir)
    assert data["page"] == "failures" and len(data["groups"]) == 2
    rules = data["groups"][0]["rules"]  # DEBIAN-12 group
    assert rules
    assert [e["fail_count"] for e in rules] == sorted(
        (e["fail_count"] for e in rules), reverse=True
    )
    worst = rules[0]
    targets = [h["target"] for h in worst["hosts"]]
    assert len(targets) == len(set(targets)) == worst["fail_count"]
    assert all(t.endswith(".example.invalid") for t in targets)
    assert worst["hosts"][0]["host_link"] == host_page_name(targets[0])
    # echo has two scans but must appear only once (latest scan counts)
    echo = next(r for r in rules if "echo.example.invalid" in {h["target"] for h in r["hosts"]})
    assert sum(1 for h in echo["hosts"] if h["target"] == "echo.example.invalid") == 1


def _overview_rows(overview: dict) -> list[dict]:
    """All rule rows of a rule_overview() tree (groups + ungrouped)."""
    rows = list(overview["ungrouped"])
    stack = list(overview["groups"])
    while stack:
        node = stack.pop()
        rows.extend(node["rules"])
        stack.extend(node["sub_groups"])
    return rows


def test_rule_overview_tree_covers_every_selected_rule(records, corpus_dir):
    for _key, recs in group_records(records).items():
        overview = rule_overview(recs)
        rows = _overview_rows(overview)
        # rules that reported notselected in every scan of this group are dropped
        all_ids = set().union(*(rec.rules for rec in recs))
        notselected = {
            rule.rule_id
            for rec in recs
            for rule in rec.rules.values()
            if rule.result == "notselected"
        } - {
            rule.rule_id
            for rec in recs
            for rule in rec.rules.values()
            if rule.result != "notselected"
        }
        assert notselected, "corpus must contain notselected rules to guard the filter"
        rule_ids = all_ids - notselected
        assert overview["rule_count"] == len(rule_ids)
        assert len(rows) == len(rule_ids)  # no duplicates, nothing lost
        assert {row["rule_id"] for row in rows} == rule_ids
        assert all(row["result"] != "notselected" for row in rows)
        # every group's counts must equal its subtree's row results
        stack = list(overview["groups"])
        while stack:
            node = stack.pop()
            counted = Counter()
            subtree = list(node["rules"])
            stack.extend(node["sub_groups"])
            pending = list(node["sub_groups"])
            while pending:
                sub = pending.pop()
                subtree.extend(sub["rules"])
                pending.extend(sub["sub_groups"])
            assert subtree, "groups without visible rules must be pruned"
            for row in subtree:
                counted[row["result"]] += 1
            assert node["counts"] == dict(counted)
        assert sum(row["fail"] for row in rows) == sum(r.fail_count for r in recs)


def test_rule_failures_counts_match_overview_fail_counts(records, corpus_dir):
    failures = build_failures_data(records, corpus_dir)
    report = build_report_data(records, corpus_dir)
    for fgroup, rgroup in zip(failures["groups"], report["groups"]):
        tests = {t["rule_id"]: t for t in _overview_rows(rgroup["rule_overview"])}
        for row in fgroup["rules"]:
            assert row["fail_count"] == tests[row["rule_id"]]["fail"]
