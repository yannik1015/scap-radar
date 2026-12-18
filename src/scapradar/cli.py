"""scapradar command line interface."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from . import __version__
from .aggregate import (
    FAILURES_PAGE,
    build_failures_data,
    build_host_data,
    build_report_data,
    latest_per_host,
    unique_host_page_names,
)
from .ingest import parse_folder
from .render.renderer import render_failures_html, render_host_html, render_html

logger = logging.getLogger("scapradar")

#: Name of the overview page inside the output directory (host pages link back
#: to it via this name).
OVERVIEW_NAME = "overview.html"


class _QuietOpenscapLibrary:
    """Drops log records emitted inside the openscap_report package."""

    def filter(self, record: logging.LogRecord) -> bool:
        return "openscap_report" not in record.pathname


def _scan_as_dict(record) -> dict:
    return {
        "target": record.target,
        "scan_time": record.scan_time.isoformat(),
        "benchmark_id": record.benchmark_id,
        "profile_id": record.profile_id,
        "source_file": str(record.source_file),
        "html_report": str(record.html_report) if record.html_report else None,
        "counts": record.counts_by_result(),
        "fail_count": record.fail_count,
        "pass_count": record.pass_count,
        "fail_ratio": round(record.fail_ratio, 4),
    }


def _print_summary(records, superseded: set) -> None:
    header = f"{'TARGET':<28} {'SCAN TIME':<26} {'PASS':>5} {'FAIL':>5} {'OTHER':>6} {'FAIL %':>7}"
    print(header)
    print("-" * len(header))
    for rec in records:
        counts = rec.counts_by_result()
        other = sum(v for k, v in counts.items() if k not in ("pass", "fail"))
        note = "  <- superseded, not aggregated" if rec.source_file in superseded else ""
        print(
            f"{rec.target:<28} {rec.scan_time.isoformat():<26} "
            f"{rec.pass_count:>5} {rec.fail_count:>5} {other:>6} "
            f"{rec.fail_ratio * 100:>6.1f}%{note}"
        )


def _write_host_pages(
    overview: Path, records, top_limit: int, latest_only: bool
) -> int:
    """Write one detail page per host next to the overview (its scan tables link
    to them) and return how many were written. Uses the same collision-resolved
    page names as the links (see unique_host_page_names), so colliding slugs
    never overwrite each other's pages."""
    base_dir = overview.parent
    page_names = unique_host_page_names(record.target for record in records)
    for target in sorted(page_names):
        data = build_host_data(
            records, base_dir=base_dir, target=target, top_limit=top_limit,
            latest_only=latest_only, overview_link=overview.name,
        )
        (base_dir / page_names[target]).write_text(
            render_host_html(data), encoding="utf-8"
        )
    return len(page_names)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scapradar",
        description="Create an overview over OpenSCAP scan results of multiple devices.",
    )
    parser.add_argument("reports_dir", type=Path, help="Folder containing *-results.xml files")
    parser.add_argument(
        "-o", "--output-dir", type=Path, metavar="DIR",
        help="Write the HTML report (overview.html + host pages) into DIR",
    )
    parser.add_argument(
        "--top", type=int, default=10, metavar="N",
        help="Number of most-frequent failed rules per view (default: 10)",
    )
    parser.add_argument("--json", action="store_true", help="Dump parsed scan data as JSON")
    parser.add_argument(
        "--all-scans", action="store_true",
        help="Aggregate every scan instead of only the latest one per host",
    )
    parser.add_argument(
        "--no-host-pages", action="store_true",
        help="Do not write one detail page per host next to the overview",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug logging")
    parser.add_argument("--version", action="version", version=f"scapradar {__version__}")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="[%(levelname)s - %(filename)s:%(funcName)s()] %(message)s",
    )
    if not args.verbose:
        # Upstream parser logs per-file validation chatter we know to expect.
        for handler in logging.getLogger().handlers:
            handler.addFilter(_QuietOpenscapLibrary())

    records = parse_folder(args.reports_dir)
    if not records:
        logger.error("No parseable scan results found in %s", args.reports_dir)
        return 1

    latest_only = not args.all_scans
    superseded: set = set()
    if latest_only:
        active = {r.source_file for r in latest_per_host(records)}
        superseded = {r.source_file for r in records} - active
        if superseded:
            logger.info(
                "%d older scan(s) superseded by newer scans of the same host "
                "(use --all-scans to include them)",
                len(superseded),
            )

    if args.json:
        json.dump([_scan_as_dict(rec) for rec in records], sys.stdout, indent=2)
        print()
    elif args.output_dir:
        overview = args.output_dir / OVERVIEW_NAME
        data = build_report_data(
            records, base_dir=args.output_dir, top_limit=args.top,
            latest_only=latest_only, host_pages=not args.no_host_pages,
        )
        args.output_dir.mkdir(parents=True, exist_ok=True)
        overview.write_text(render_html(data), encoding="utf-8")
        logger.info("Wrote HTML overview to %s", overview)
        failures = args.output_dir / FAILURES_PAGE
        failures.write_text(
            render_failures_html(
                build_failures_data(
                    records, base_dir=args.output_dir, latest_only=latest_only,
                    host_pages=not args.no_host_pages, overview_link=overview.name,
                )
            ),
            encoding="utf-8",
        )
        logger.info(
            "Wrote rule-failures page to %s (target of every 'hosts' button)",
            failures,
        )
        if args.no_host_pages:
            logger.info("Skipped per-host pages (--no-host-pages)")
        else:
            count = _write_host_pages(
                overview, records, top_limit=args.top, latest_only=latest_only
            )
            logger.info(
                "Wrote %d per-host page(s) into %s (linked from the host names)",
                count,
                args.output_dir,
            )
    else:
        _print_summary(records, superseded)
    return 0


if __name__ == "__main__":
    sys.exit(main())
