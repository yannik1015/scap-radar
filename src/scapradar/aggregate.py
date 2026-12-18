"""Pure statistics over ScanRecords; all outputs are JSON-ready plain dicts."""

from __future__ import annotations

import hashlib
import os
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from .model import ScanRecord, SEVERITY_ORDER

_BENCHMARK_PREFIX = "xccdf_org.ssgproject.content_benchmark_"
_PROFILE_PREFIX = "xccdf_org.ssgproject.content_profile_"


def benchmark_label(benchmark_id: str) -> str:
    return benchmark_id.removeprefix(_BENCHMARK_PREFIX).replace("_", " ").title()


def profile_label(profile_id: str) -> str:
    return profile_id.removeprefix(_PROFILE_PREFIX).replace("_", " ").title()


def host_slug(target: str) -> str:
    """Filename-safe form of a hostname, used for the per-host page name."""
    return re.sub(r"[^a-z0-9]+", "-", target.lower()).strip("-") or "host"


def host_page_name(target: str) -> str:
    """File name of the per-host page (written next to the overview)."""
    return f"host-{host_slug(target)}.html"


def unique_host_page_names(targets: Iterable[str]) -> dict[str, str]:
    """Map every target to a *distinct* host page file name.

    ``host_page_name`` alone can collide (``web-1.example`` and
    ``web.1.example`` share a slug), which would make one host overwrite the
    other's page and silently merge their data. Targets whose plain page name
    collides each get a short hash of the original target appended instead;
    single-target slugs keep their clean name.
    """
    by_page: dict[str, list[str]] = defaultdict(list)

    for target in sorted(set(targets)):
        by_page[host_page_name(target)].append(target)
        
    names: dict[str, str] = {}
    taken: set[str] = set()

    for page, group in by_page.items():
        if len(group) == 1:
            names[group[0]] = page
            taken.add(page)

    for page, group in sorted(by_page.items()):
        if len(group) < 2:
            continue

        for target in group:
            digest = hashlib.sha256(target.encode("utf-8")).hexdigest()
            size = 8
            name = f"host-{host_slug(target)}-{digest[:size]}.html"
            while name in taken:  # pathological: a real host equals a hash suffix
                size += 4
                name = f"host-{host_slug(target)}-{digest[:size]}.html"
            names[target] = name
            taken.add(name)

    return names


def _host_link(target: str, host_names: dict[str, str] | None) -> str:
    """Page name for a host's detail page (collision-resolved when a map was
    computed by the caller; plain slug name as fallback)."""
    return (host_names or {}).get(target) or host_page_name(target)


#: Page listing, per failed rule, all hosts that failed it (rule links point
#: into it via the anchors below).
FAILURES_PAGE = "rule-failures.html"


def rule_anchor(rule_id: str) -> str:
    """Anchor id of a rule inside the failures page (rule ids are URL-safe)."""
    return "rule-" + rule_id


def _rel_link(path: Path | None, base_dir: Path) -> str | None:
    if path is None:
        return None
    return Path(os.path.relpath(path, base_dir)).as_posix()


def scan_row(
    record: ScanRecord,
    base_dir: Path,
    host_pages: bool = True,
    host_names: dict[str, str] | None = None,
) -> dict:
    """One scan as a table row / chart entry, with links relative to base_dir.

    ``host_pages=False`` drops the per-host page link (used with --no-host-pages,
    where those pages are not written and the link would be dead). ``host_names``
    is the collision-resolved page-name map from ``unique_host_page_names``.
    """
    counts = record.counts_by_result()
    other = sum(v for k, v in counts.items() if k not in ("pass", "fail"))
    severity = Counter(
        rule.severity for rule in record.counted_rules if rule.result == "fail"
    )
    return {
        "id": record.source_file.name,
        "target": record.target,
        "scan_time": record.scan_time.isoformat(timespec="minutes"),
        "benchmark": benchmark_label(record.benchmark_id),
        "profile": profile_label(record.profile_id),
        "pass": counts.get("pass", 0),
        "fail": counts.get("fail", 0),
        "other": other,
        "fail_ratio": round(record.fail_ratio * 100, 1),
        "severity": {s: severity.get(s, 0) for s in SEVERITY_ORDER},
        "host_link": _host_link(record.target, host_names) if host_pages else None,
        "html_link": _rel_link(record.html_report, base_dir),
        "xml_link": _rel_link(record.source_file, base_dir),
    }


def group_records(records: list[ScanRecord]) -> dict[tuple[str, str], list[ScanRecord]]:
    groups: dict[tuple[str, str], list[ScanRecord]] = defaultdict(list)
    for record in records:
        groups[record.key].append(record)
    return groups


def latest_per_host(records: list[ScanRecord]) -> list[ScanRecord]:
    """Most recent scan per hostname within its benchmark/profile group, so a
    host that was rescanned is not counted twice in the aggregated stats."""

    def keep_newest(key_fn):
        newest: dict[tuple, ScanRecord] = {}
        for record in records:
            key = key_fn(record)
            current = newest.get(key)
            if current is None or record.scan_time > current.scan_time:
                newest[key] = record
        return list(newest.values())

    return keep_newest(lambda r: (r.target,) + r.key)


def latest_per_target(records: list[ScanRecord]) -> list[ScanRecord]:
    """Most recent scan per hostname overall (mixed view: one row per host)."""
    newest: dict[str, ScanRecord] = {}
    for record in records:
        current = newest.get(record.target)
        if current is None or record.scan_time > current.scan_time:
            newest[record.target] = record
    return list(newest.values())


def superseded_scans(
    records: list[ScanRecord],
    active: list[ScanRecord],
    base_dir: Path,
    host_pages: bool = True,
    host_names: dict[str, str] | None = None,
) -> list[dict]:
    """Scans excluded from the stats because a newer scan of the same host exists."""
    active_files = {r.source_file for r in active}
    return [
        scan_row(r, base_dir, host_pages=host_pages, host_names=host_names)
        for r in sorted(
            (r for r in records if r.source_file not in active_files),
            key=lambda r: r.scan_time,
            reverse=True,
        )
    ]


_RESULT_ORDER = ("pass", "fail", "notchecked", "error", "unknown")


def result_rows(records: list[ScanRecord]) -> list[dict]:
    """Rule Results panel (like the standalone reports): count + percent per
    result value, over all counted rules of the group's scans."""
    counts: Counter[str] = Counter()
    for record in records:
        counts.update(record.counts_by_result())
    total = sum(counts.values())
    names = [n for n in _RESULT_ORDER if n in counts] + sorted(
        set(counts) - set(_RESULT_ORDER)
    )
    return [
        {"result": n, "count": counts[n], "percent": round(counts[n] / total * 100, 1)}
        for n in names
        if total
    ]


def severity_rows(records: list[ScanRecord]) -> list[dict]:
    """Severity of Failed Rules panel: count + percent per severity (of fails)."""
    totals = severity_fail_totals(records)
    total = sum(totals.values())
    return [
        {"severity": s, "count": totals[s], "percent": round(totals[s] / total * 100, 1)}
        for s in SEVERITY_ORDER
        if totals[s]
    ]


def severity_fail_totals(records: list[ScanRecord]) -> dict[str, int]:
    totals: Counter[str] = Counter()
    for record in records:
        for rule in record.counted_rules:
            if rule.result == "fail":
                totals[rule.severity] += 1
    return {s: totals.get(s, 0) for s in SEVERITY_ORDER}


def _severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 99


def _failed_rules_tally(records: list[ScanRecord]) -> list[dict]:
    """Rules that failed in at least one scan, with their fail counts."""
    tally: dict[str, dict] = {}
    for record in records:
        for rule in record.rules.values():
            if rule.result != "fail":
                continue
            entry = tally.setdefault(
                rule.rule_id,
                {"rule_id": rule.rule_id, "title": rule.title,
                 "severity": rule.severity, "fail_count": 0},
            )
            entry["fail_count"] += 1
    return list(tally.values())


def top_failed_rules(records: list[ScanRecord], limit: int | None = None) -> list[dict]:
    """Rules that failed in the most scans (a host rescanned twice counts twice)."""
    rows = _failed_rules_tally(records)
    rows.sort(
        key=lambda e: (-e["fail_count"], _severity_rank(e["severity"]), e["title"])
    )
    return rows[:limit]


def top_severe_failures(records: list[ScanRecord], limit: int | None = None) -> list[dict]:
    """Failed rules ordered by severity first, then by how often they failed."""
    rows = _failed_rules_tally(records)
    rows.sort(
        key=lambda e: (_severity_rank(e["severity"]), -e["fail_count"], e["title"])
    )
    return rows[:limit]


def _summary(records: list[ScanRecord]) -> dict:
    """Aggregated numbers for one benchmark/profile group (or all scans)."""
    counts: Counter[str] = Counter()
    for record in records:
        counts.update(record.counts_by_result())
    counted = sum(counts.values())
    return {
        "hosts": len({r.target for r in records}),
        "scans": len(records),
        "pass": counts.get("pass", 0),
        "fail": counts.get("fail", 0),
        "fail_ratio": round(counts.get("fail", 0) / counted * 100, 1) if counted else 0.0,
        "high_severity_fails": severity_fail_totals(records)["high"],
    }


def all_tests(records: list[ScanRecord]) -> list[dict]:
    """Rule Overview (like the standalone reports): one row per rule with a
    single Result badge; 'mixed' when the group's scans disagree."""

    def severity_rank(severity: str) -> int:
        return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 99

    rows = _rule_rows(records)
    rows.sort(key=lambda e: (-e["fail"], severity_rank(e["severity"]), e["title"]))
    return rows


def _rule_rows(records: list[ScanRecord]) -> list[dict]:
    """One row per rule, Result aggregated over ``records`` ('mixed' when the
    scans disagree); keeps fail/pass counts for badges and filters."""
    tally: dict[str, dict] = {}
    for record in records:
        for rule in record.rules.values():
            entry = tally.setdefault(
                rule.rule_id,
                {"rule_id": rule.rule_id, "title": rule.title,
                 "severity": rule.severity, "results": Counter()},
            )
            entry["results"][rule.result] += 1
    rows = []
    for entry in tally.values():
        results = entry["results"]
        if len(results) == 1:
            result, detail = next(iter(results)), ""
        else:
            result = "mixed"
            detail = " / ".join(f"{n} {name}" for name, n in results.most_common())
        rows.append(
            {
                "rule_id": entry["rule_id"],
                "title": entry["title"],
                "severity": entry["severity"],
                "result": result,
                "detail": detail,
                "fail": results.get("fail", 0),
                "pass": results.get("pass", 0),
            }
        )
    return rows


def rule_overview(records: list[ScanRecord]) -> dict:
    """Rule Overview like the standalone report's: the benchmark's rule-group
    tree (collapsible sections, "Nx fail" badges per group) with each rule
    carrying its aggregated Result badge. Rules that only ever report
    ``notselected`` (not part of the profile) are left out, and groups whose
    whole subtree drops out with them are pruned. Rules outside any group
    (should be none, but XCCDF allows it) come first, ungrouped."""
    rows_by_id = {
        row["rule_id"]: row
        for row in _rule_rows(records)
        if row["result"] != "notselected"
    }
    # the group tree is part of the Benchmark doc, identical for every scan of
    # this benchmark - take the newest scan that has one
    tree_src = max((r for r in records if r.group_tree),
                   key=lambda r: r.scan_time, default=None)

    def build(group: dict) -> dict | None:
        node = {
            "group_id": group["group_id"],
            "title": group["title"],
            "rules": [rows_by_id[rid] for rid in group["rules"] if rid in rows_by_id],
            "sub_groups": [sub for sub in (build(s) for s in group["sub_groups"])
                           if sub is not None],
        }
        if not node["rules"] and not node["sub_groups"]:
            return None  # nothing visible left after dropping notselected rules
        counts: Counter[str] = Counter()
        for row in node["rules"]:
            counts[row["result"]] += 1
        for sub in node["sub_groups"]:
            counts.update(sub["counts"])
        node["counts"] = dict(counts)
        return node

    used = set()
    groups = []
    if tree_src is not None:
        groups = [g for g in (build(gr) for gr in tree_src.group_tree) if g is not None]

        def mark(node: dict) -> None:
            used.update(r["rule_id"] for r in node["rules"])
            for sub in node["sub_groups"]:
                mark(sub)

        for g in groups:
            mark(g)
    ungrouped = [row for row in rows_by_id.values() if row["rule_id"] not in used]
    ungrouped.sort(key=lambda row: row["title"])
    return {"rule_count": len(rows_by_id), "groups": groups, "ungrouped": ungrouped}


def rule_failures(
    records: list[ScanRecord],
    base_dir: Path,
    host_pages: bool = True,
    host_names: dict[str, str] | None = None,
) -> list[dict]:
    """For every rule that failed in at least one of ``records``, the hosts
    that failed it (one entry per host, from that host's scan in ``records``)."""
    tally: dict[str, dict] = {}
    for record in records:
        for rule in record.rules.values():
            if rule.result != "fail":
                continue
            entry = tally.setdefault(
                rule.rule_id,
                {"rule_id": rule.rule_id, "title": rule.title,
                 "severity": rule.severity, "hosts": {}},
            )
            entry["hosts"][record.target] = {
                "target": record.target,
                "scan_time": record.scan_time.isoformat(timespec="minutes"),
                "host_link": _host_link(record.target, host_names) if host_pages else None,
                "html_link": _rel_link(record.html_report, base_dir),
            }
    rows = []
    for entry in tally.values():
        hosts = sorted(entry["hosts"].values(), key=lambda h: h["target"])
        rows.append(
            {
                "rule_id": entry["rule_id"],
                "title": entry["title"],
                "severity": entry["severity"],
                "fail_count": len(hosts),
                "hosts": hosts,
            }
        )
    rows.sort(
        key=lambda e: (-e["fail_count"], _severity_rank(e["severity"]), e["title"])
    )
    return rows


def history_series(records: list[ScanRecord], base_dir: Path) -> list[dict]:
    """Per-host scan history over time (ALL scans, including superseded ones —
    that's exactly what the trend graphs are built from)."""
    by_target: dict[str, list[ScanRecord]] = defaultdict(list)
    for record in records:
        by_target[record.target].append(record)
    series = []
    for target, recs in sorted(by_target.items()):
        points = sorted(recs, key=lambda r: r.scan_time)
        series.append(
            {
                "target": target,
                "points": [
                    {
                        "t": int(r.scan_time.timestamp() * 1000),
                        "scan_time": r.scan_time.isoformat(timespec="minutes"),
                        "fail": r.fail_count,
                        "pass": r.pass_count,
                        "fail_ratio": round(r.fail_ratio * 100, 1),
                        "html_link": _rel_link(r.html_report, base_dir),
                    }
                    for r in points
                ],
            }
        )
    return series


def history_aggregate(records: list[ScanRecord]) -> list[dict]:
    """Group-level trend over time: one point per calendar day holding ALL scans
    of that day (counts and overall fail ratio across the day's scans)."""
    by_day: dict = defaultdict(list)
    for record in records:
        by_day[record.scan_time.date()].append(record)
    points = []
    for day in sorted(by_day):
        recs = by_day[day]
        fails = sum(r.fail_count for r in recs)
        counted = sum(len(r.counted_rules) for r in recs)
        points.append(
            {
                "day": day.isoformat(),
                "hosts": len(recs),
                "fail": fails,
                "pass": sum(r.pass_count for r in recs),
                "fail_ratio": round(fails / counted * 100, 1) if counted else 0.0,
            }
        )
    return points


def rule_details(records: list[ScanRecord]) -> dict[str, dict]:
    """Rule metadata (description, rationale, references, remediation),
    stored once per rule_id across all scans."""
    details: dict[str, dict] = {}
    for record in records:
        for rule in record.rules.values():
            if rule.rule_id in details:
                continue
            details[rule.rule_id] = {
                "title": rule.title,
                "severity": rule.severity,
                "description": rule.description,
                "rationale": rule.rationale,
                "references": [list(ref) for ref in rule.references],
                "fix": rule.fix,
            }
    return details


def _stats_block(active: list[ScanRecord], base_dir: Path, top_limit: int) -> dict:
    """Stats computed from one set of scans (the panels, top failures and the
    rule overview) - shared by the group, mixed and per-host views."""
    return {
        "summary": _summary(active),
        "severity_totals": severity_fail_totals(active),
        "result_rows": result_rows(active),
        "severity_rows": severity_rows(active),
        "top_failures": top_failed_rules(active, top_limit),
        "top_severe": top_severe_failures(active, top_limit),
    }


def build_report_data(
    records: list[ScanRecord],
    base_dir: Path,
    top_limit: int = 10,
    latest_only: bool = True,
    host_pages: bool = True,
) -> dict:
    """Complete dataset for the HTML page: grouped views + mixed comparison view.

    By default only the most recent scan per host feeds the aggregated stats;
    superseded scans are listed for transparency (``latest_only=False`` keeps
    every scan, e.g. for the M3 history graphs). ``host_pages=False`` removes the
    links to the per-host detail pages (they are not written in that mode).
    """
    host_names = unique_host_page_names(r.target for r in records)
    groups = []
    for (benchmark_id, profile_id), recs in sorted(group_records(records).items()):
        active = latest_per_host(recs) if latest_only else list(recs)
        history = history_series(recs, base_dir)  # per host: kept for host pages
        history_agg = history_aggregate(recs)
        groups.append(
            {
                "label": f"{benchmark_label(benchmark_id)} / {profile_label(profile_id)}",
                "benchmark_id": benchmark_id,
                "profile_id": profile_id,
                "scans": sorted(
                    (scan_row(r, base_dir, host_pages=host_pages, host_names=host_names)
                     for r in active),
                    key=lambda row: -row["fail_ratio"],
                ),
                "superseded": superseded_scans(
                    recs, active, base_dir, host_pages, host_names
                ),
                "history": history,
                "history_aggregate": history_agg,
                "has_history": len(history_agg) >= 2,
                **_stats_block(active, base_dir, top_limit),
                "rule_overview": rule_overview(active),
            }
        )
    active_all = latest_per_target(records) if latest_only else list(records)
    mixed = {
        "scans": sorted(
            (scan_row(r, base_dir, host_pages=host_pages, host_names=host_names)
             for r in active_all),
            key=lambda row: -row["fail_ratio"],
        ),
        "superseded": superseded_scans(records, active_all, base_dir, host_pages, host_names),
        **_stats_block(active_all, base_dir, top_limit),
    }
    return {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "scan_count": len(records),
        "used_scans": len(active_all),
        "latest_only": latest_only,
        "host_count": len({r.target for r in records}),
        "failures_link": FAILURES_PAGE,
        "rule_details": rule_details(records),
        "groups": groups,
        "mixed": mixed,
    }


def build_host_data(
    records: list[ScanRecord],
    base_dir: Path,
    target: str,
    top_limit: int = 10,
    latest_only: bool = True,
    overview_link: str = "overview.html",
) -> dict:
    """Dataset for one host's detail page: everything scoped to that hostname.

    One section per benchmark/profile the host was scanned with, aggregating its
    newest scan per benchmark (older scans stay listed in the expander) plus the
    trend over *all* of the host's scans - the per-host ``history_series`` the
    overview only embeds for later use is rendered here.
    """
    host_names = unique_host_page_names(r.target for r in records)
    own = [r for r in records if r.target == target]
    if not own:
        raise ValueError(f"no scans found for host {target!r}")
    groups = []
    for (benchmark_id, profile_id), recs in sorted(group_records(own).items()):
        active = latest_per_host(recs) if latest_only else list(recs)
        history_agg = history_aggregate(recs)
        groups.append(
            {
                "label": f"{benchmark_label(benchmark_id)} / {profile_label(profile_id)}",
                "benchmark_id": benchmark_id,
                "profile_id": profile_id,
                "latest_time": max(r.scan_time for r in recs).isoformat(timespec="minutes"),
                "scans": sorted(
                    (scan_row(r, base_dir, host_names=host_names) for r in active),
                    key=lambda row: row["scan_time"],
                    reverse=True,
                ),
                "superseded": superseded_scans(recs, active, base_dir, host_names=host_names),
                "history": history_series(recs, base_dir),
                "history_aggregate": history_agg,
                "has_history": len(history_agg) >= 2,
                **_stats_block(active, base_dir, top_limit),
                "rule_overview": rule_overview(active),
            }
        )
    return {
        "page": "host",
        "target": target,
        "generated": datetime.now().isoformat(timespec="seconds"),
        "scan_count": len(own),
        "used_scans": sum(len(g["scans"]) for g in groups),
        "latest_only": latest_only,
        "benchmark_count": len(groups),
        "overview_link": overview_link,
        "failures_link": FAILURES_PAGE,
        "rule_details": rule_details(own),
        "groups": groups,
    }


def build_failures_data(
    records: list[ScanRecord],
    base_dir: Path,
    latest_only: bool = True,
    host_pages: bool = True,
    overview_link: str = "overview.html",
) -> dict:
    """Dataset for the "which hosts failed this rule" page: one section per
    benchmark/profile group, listing every rule that failed at least once and
    the hosts that failed it (latest scan per host by default)."""
    host_names = unique_host_page_names(r.target for r in records)
    groups = []
    for (benchmark_id, profile_id), recs in sorted(group_records(records).items()):
        active = latest_per_host(recs) if latest_only else list(recs)
        groups.append(
            {
                "label": f"{benchmark_label(benchmark_id)} / {profile_label(profile_id)}",
                "benchmark_id": benchmark_id,
                "profile_id": profile_id,
                "rules": rule_failures(
                    active, base_dir, host_pages=host_pages, host_names=host_names
                ),
            }
        )
    return {
        "page": "failures",
        "generated": datetime.now().isoformat(timespec="seconds"),
        "scan_count": len(records),
        "latest_only": latest_only,
        "overview_link": overview_link,
        "failures_link": FAILURES_PAGE,
        "groups": groups,
    }
