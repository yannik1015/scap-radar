"""Shared fixtures.

All tests run against the anonymised real-report corpus in
``tests/data/reports/`` - the fixtures are committed directly (fictional
hostnames on the RFC 2606 domain ``example.invalid``, faked network/hardware
identifiers, masked password hashes), so they are safe to publish.
No test reads Example-Reports/ itself.
"""

from pathlib import Path

import pytest

from scapradar.ingest import parse_folder

CORPUS = Path(__file__).resolve().parent / "data" / "reports"


@pytest.fixture(scope="session")
def corpus_dir() -> Path:
    assert CORPUS.is_dir(), "test corpus missing from the repository"
    return CORPUS


@pytest.fixture(scope="session")
def records(corpus_dir):
    return parse_folder(corpus_dir)
