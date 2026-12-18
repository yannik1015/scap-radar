"""CLI end-to-end: an output folder with the overview plus one linked page per host."""

from scapradar.aggregate import host_page_name
from scapradar.cli import FAILURES_PAGE, OVERVIEW_NAME, main


def test_cli_writes_report_folder_with_one_page_per_host(corpus_dir, tmp_path):
    out_dir = tmp_path / "report"
    assert main([str(corpus_dir), "-o", str(out_dir)]) == 0
    overview = out_dir / OVERVIEW_NAME
    assert overview.is_file()
    assert (out_dir / FAILURES_PAGE).is_file()
    pages = sorted(p.name for p in out_dir.glob("host-*.html"))
    assert len(pages) == 7  # one per distinct hostname, not per scan
    assert "host-echo-example-invalid.html" in pages
    html = overview.read_text(encoding="utf-8")
    for page in pages:  # every host page is reachable from the overview
        assert f'href="{page}"' in html
    assert f'href="{FAILURES_PAGE}#' in html  # hosts buttons link there
    # nothing is written outside the output dir
    assert not list(tmp_path.glob("*.html"))


def test_cli_no_host_pages_flag(corpus_dir, tmp_path):
    out_dir = tmp_path / "report"
    assert main([str(corpus_dir), "-o", str(out_dir), "--no-host-pages"]) == 0
    assert (out_dir / OVERVIEW_NAME).is_file()
    assert not list(out_dir.glob("host-*.html"))
    assert host_page_name("echo.example.invalid") not in (
        out_dir / OVERVIEW_NAME
    ).read_text(encoding="utf-8")


def test_cli_colliding_host_slugs_get_separate_pages(corpus_dir, tmp_path):
    # security review F2: alpha.example.invalid vs alpha-example.invalid share
    # a slug - without disambiguation the second page overwrote the first.
    in_dir = tmp_path / "reports"
    in_dir.mkdir()
    text = (corpus_dir / "20261205-alpha-cis-results.xml").read_text(encoding="utf-8")
    (in_dir / "20261205-alpha-cis-results.xml").write_text(text, encoding="utf-8")
    (in_dir / "20261205-alphax-cis-results.xml").write_text(
        text.replace(
            "<target>alpha.example.invalid</target>",
            "<target>alpha-example.invalid</target>",
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "report"
    assert main([str(in_dir), "-o", str(out_dir)]) == 0
    pages = sorted(p.name for p in out_dir.glob("host-*.html"))
    assert len(pages) == 2  # two hosts, no silent overwrite
    assert "host-alpha-example-invalid.html" not in pages  # both got suffixed
    html = (out_dir / OVERVIEW_NAME).read_text(encoding="utf-8")
    for page in pages:  # overview links to BOTH pages
        assert f'href="{page}"' in html
    heads = {
        (out_dir / page).read_text(encoding="utf-8").split("<h1>")[1].split("<")[0]
        for page in pages
    }
    assert heads == {"alpha.example.invalid", "alpha-example.invalid"}
