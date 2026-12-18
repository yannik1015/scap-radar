"""Core data model shared by ingest, aggregate and render layers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

# XCCDF result values that must not influence device rankings or stats.
EXCLUDED_RESULTS = frozenset({"notselected", "notapplicable", "informational"})

SEVERITY_ORDER = ("high", "medium", "low", "info", "unknown")


@dataclass(frozen=True)
class RuleOutcome:
    """Evaluation outcome of one rule inside one scan (details truncated)."""

    rule_id: str
    title: str
    severity: str
    result: str
    description: str = ""
    rationale: str = ""
    references: tuple[tuple[str, str, tuple[str, ...]], ...] = ()
    fix: str = ""

    @property
    def counts(self) -> bool:
        return self.result not in EXCLUDED_RESULTS


@dataclass(frozen=True)
class ScanRecord:
    """One parsed XCCDF result file = one scan of one device at one time."""

    source_file: Path
    html_report: Path | None
    target: str
    scan_time: datetime
    benchmark_id: str
    profile_id: str
    rules: dict[str, RuleOutcome] = field(repr=False, default_factory=dict)
    # Benchmark rule-group tree (plain nested dicts: group_id/title/rules/sub_groups)
    group_tree: tuple[dict, ...] = ()

    @property
    def key(self) -> tuple[str, str]:
        """Cross-device comparisons are only meaningful per benchmark+profile."""
        return (self.benchmark_id, self.profile_id)

    @property
    def counted_rules(self) -> list[RuleOutcome]:
        return [rule for rule in self.rules.values() if rule.counts]

    def counts_by_result(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for rule in self.counted_rules:
            counts[rule.result] = counts.get(rule.result, 0) + 1
        return counts

    @property
    def fail_count(self) -> int:
        return sum(1 for rule in self.counted_rules if rule.result == "fail")

    @property
    def pass_count(self) -> int:
        return sum(1 for rule in self.counted_rules if rule.result == "pass")

    @property
    def fail_ratio(self) -> float:
        counted = len(self.counted_rules)
        return self.fail_count / counted if counted else 0.0
