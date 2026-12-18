"""Privacy guards for the committed test corpus (tests/data/reports/).

The fixtures are anonymised copies of real scan results. These tests are the
permanence guarantee: real identifiers may never (re-)appear in them -
neither as data nor as filenames. The checks are deliberately allow-list
based: they verify that every identifier in the corpus is one of the fictional
fixture values, instead of blacklisting the real ones - so the guard itself
contains no private data either.
"""

import re
from pathlib import Path

import pytest

CORPUS = Path(__file__).resolve().parent / "data" / "reports"

# the fictional fixture network: RFC 5737 doc IPv4, doc ULA with faked
# interface ids, faked locally-administered MACs
FAKE_ULAPREFIX = "fd00:23:4567:89ab"
MAC = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}(?![0-9a-fA-F:])")
FAKE_MAC = re.compile(r"(?:02:00:00:00:00:[0-9a-f]{2}|00:00:00:00:00:00)")

# password hashes from OVAL /etc/shadow findings must never be real
HASH_PATTERNS = [r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}", r"\$y\$\w{3}\$[\w./]+\$[\w./]+"]

FAKE_TOKENS = {"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf"}


@pytest.fixture(scope="session")
def corpus_texts():
    return {p: p.read_text(encoding="utf-8") for p in sorted(CORPUS.iterdir())}


def test_corpus_is_committed_and_named_fictitiously():
    names = sorted(p.name for p in CORPUS.iterdir())
    assert len(names) == 16  # 8 scans x (xml + html sibling)
    assert all(re.match(r"2026120[25]-[a-z]+-cis-(results\.xml|report\.html)$", n)
               for n in names)
    assert {n.split("-")[1] for n in names} <= FAKE_TOKENS


def test_no_rfc1918_addresses(corpus_texts):
    """Real LANs use private ranges; the fixtures' host addresses are RFC 5737
    docs. Exception: the CIS rule text itself carries the sample addresses
    192.168.1.1/.1.2 (~7x each) - upstream documentation, not our data.
    (10.x.x.x is not checked at all: CIS section numbers look identical.)"""
    rx = re.compile(r"\b(?:192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")
    cis_examples = {"192.168.1.1", "192.168.1.2"}
    for path, text in corpus_texts.items():
        match = next((m for m in rx.finditer(text)
                      if m.group(0) not in cis_examples), None)
        assert match is None, f"{path.name} has private address {match.group(0)}"


def test_host_facts_use_fixture_addresses(corpus_texts):
    """Allow-list: every IPv4 in XML target-facts is a fixture doc address
    (or the generic loopback reported alongside it)."""
    for path, text in corpus_texts.items():
        if path.suffix != ".xml":
            continue
        for fact in re.findall(r"<fact[^>]*>.*?</fact>", text, re.S):
            for addr in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", fact):
                assert (addr.startswith("192.0.2.") or addr == "127.0.0.1"), \
                    f"{path.name}: fact IP {addr}"


def test_only_fixture_ipv6_and_macs(corpus_texts):
    """Every ULA/link-local address and MAC must be a fixture fake."""
    for path, text in corpus_texts.items():
        for addr in re.findall(r"\bfd[0-9a-fA-F]{2}:[0-9a-fA-F:]+", text):
            assert addr.startswith(FAKE_ULAPREFIX), f"{path.name}: ULA {addr}"
        for m in MAC.finditer(text):
            assert FAKE_MAC.fullmatch(m.group(0)), f"{path.name}: MAC {m.group(0)}"
        for addr in re.findall(r"fe80[0-9a-fA-F:%.]*", text):
            assert ("ff:fe00" in addr or addr.rstrip(":0") == "fe80"), \
                f"{path.name}: fe80 {addr}"


def test_no_password_hashes_in_html_fixtures(corpus_texts):
    rxs = [re.compile(p) for p in HASH_PATTERNS]
    for path, text in corpus_texts.items():
        if path.suffix != ".html":
            continue
        for rx in rxs:
            assert rx.search(text) is None, path.name


def test_html_siblings_carry_the_fake_target(corpus_texts):
    """Every fixture HTML must show its fictional target - if a real report
    were ever copied over a fixture, its real FQDN trips this check."""
    for path, text in corpus_texts.items():
        if path.suffix != ".html":
            continue
        fake = path.name.split("-")[1]
        assert f"{fake}.example.invalid" in text, path.name


def test_scan_identity_is_fictional(corpus_texts):
    """<target>/<identity> are the anonymised values, never root or a real host."""
    for path, text in corpus_texts.items():
        if path.suffix != ".xml":
            continue
        targets = re.findall(r"<target>([^<]+)</target>", text)
        assert targets and all(t.endswith(".example.invalid") for t in targets)
        identity = re.search(r"<identity[^>]*>[^<]*<", text)
        assert identity and identity.group(0).endswith(">scanner<")


def test_html_siblings_are_real_reports(records, corpus_dir):
    """The fixture HTML files are the upstream openscap-report pages (with
    anonymised host/IP/MAC data), not stubs."""
    some = next(rec for rec in records if rec.html_report)
    text = (corpus_dir / some.html_report.name).read_text(encoding="utf-8")
    assert "OpenSCAP Evaluation Report" in text
    assert some.target in text  # the anonymised Evaluation target


def test_host_identities_are_anonymised(records):
    """scapradar reads host identity from the XML - it must be the fake one."""
    assert {rec.target for rec in records} == {
        f"{name}.example.invalid"
        for name in ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf")
    }
