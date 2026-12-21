"""Turn a folder of OpenSCAP result files into ScanRecord objects."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path

from openscap_report.scap_results_parser import SCAPResultsParser

from .model import RuleOutcome, ScanRecord

logger = logging.getLogger(__name__)


class ScanParseError(Exception):
    """Raised when a file cannot be turned into a ScanRecord."""


def _parse_scan_time(raw: str, xml_name: str) -> datetime:
    """Parse a TestResult start-time into a *timezone-aware* datetime.

    The XSD allows naive stamps (no UTC offset) and stamps ``fromisoformat``
    rejects (out-of-range components; end-of-day ``24:00:00`` on older
    Pythons); mixing naive and aware datetimes later crashes aggregation, so
    naive times are assumed UTC and the rest becomes a normal per-file skip
    instead of an uncaught ``ValueError``.
    """
    try:
        stamp = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ScanParseError(f"{xml_name}: invalid start-time {raw!r}") from exc
    if stamp.tzinfo is None:
        logger.warning(
            "%s: start-time %r has no UTC offset - assuming UTC", xml_name, raw
        )
        stamp = stamp.replace(tzinfo=UTC)
    return stamp


def find_result_files(folder: Path) -> list[Path]:
    """Find XCCDF result XMLs in *folder* (recursive).

    Prefers the naming convention ``<date>-<host>-cis-results.xml``; if that
    matches nothing, falls back to every ``*.xml`` in the folder.
    """
    if not folder.is_dir():
        raise NotADirectoryError(f"Not a directory: {folder}")
    files = sorted(folder.rglob("*-results.xml"))
    if not files:
        files = sorted(folder.rglob("*.xml"))
    return files


def _html_report_for(xml_file: Path) -> Path | None:
    sibling = xml_file.with_name(xml_file.name.replace("-results.xml", "-report.html"))
    if sibling.is_file():
        return sibling
    else:
        logger.warning(
            "Not HTML Report %s found", sibling
        )
        return None


def _group_tree(groups) -> tuple[dict, ...]:
    """Convert upstream Group objects into plain JSON-ready nested dicts."""
    return tuple(
        {
            "group_id": group.group_id,
            "title": group.title or group.group_id,
            "rules": tuple(group.rules_ids),
            "sub_groups": _group_tree(group.sub_groups),
        }
        for group in groups
    )


def parse_scan(xml_file: Path) -> ScanRecord:
    try:
        report = SCAPResultsParser(xml_file.read_bytes()).parse_report()
    except Exception as exc:
        # Upstream raises assorted error types (lxml, OSError, ValueError, ...).
        raise ScanParseError(f"Cannot parse {xml_file.name}: {exc}") from exc

    scan = report.scan_result
    if not scan.start_time:
        raise ScanParseError(f"{xml_file.name}: TestResult has no start-time")

    rules = {
        rule_id: RuleOutcome(
            rule_id=rule_id,
            title=rule.title or rule_id,
            severity=(rule.severity or "unknown").lower(),
            result=rule.result or "unknown",
            description=(rule.description or "")[:5000],
            rationale=(rule.rationale or "")[:4000],
            references=tuple(
                (ref.name, ref.href, tuple(ref.ref_ids)) for ref in rule.references
            ),
            fix=(rule.remediations[0].fix if rule.remediations else "")[:4000],
        )
        for rule_id, rule in report.rules.items()
    }
    return ScanRecord(
        source_file=xml_file,
        html_report=_html_report_for(xml_file),
        target=scan.target or xml_file.stem,
        scan_time=_parse_scan_time(scan.start_time, xml_file.name),
        benchmark_id=scan.benchmark_id or "unknown",
        profile_id=scan.profile_id or "unknown",
        rules=rules,
        group_tree=_group_tree(report.groups.values()),
    )


def parse_folder(folder: Path) -> list[ScanRecord]:
    """Parse all result files; unparseable files are logged and skipped."""
    records: list[ScanRecord] = []
    for xml_file in find_result_files(folder):
        try:
            records.append(parse_scan(xml_file))
        except ScanParseError as exc:
            logger.warning("Skipping file: %s", exc)
    records.sort(key=lambda rec: (rec.target, rec.scan_time))
    return records
