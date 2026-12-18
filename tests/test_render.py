import json
import re

from scapradar.aggregate import (
    build_failures_data,
    build_host_data,
    build_report_data,
    host_page_name,
    rule_anchor,
)
from scapradar.render.renderer import render_failures_html, render_host_html, render_html


def test_top_summary_table_links_to_group_sections(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    assert 'id="group0"' in html and 'id="group1"' in html
    assert 'href="#group0"' in html and 'href="#mixedSection"' in html
    assert html.count('>View more</a>') == 3  # 2 groups + mixed row
    # every in-page summary link (row labels included, not just the buttons)
    # carries the data-mixed marker that app.js's view switch keys on
    assert html.count('data-mixed="true"') == 2  # mixed row: label + View more
    assert html.count('data-mixed="false"') == 4  # 2 group rows x (label + View more)


def test_rule_overview_tree_rendered(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    # collapsed by default (no "open"), expanded via the summary
    assert html.count('<details class="alltests rule-overview">') == 2
    assert 'rule-overview" open' not in html
    assert html.count("Most severe failures") == 3  # 2 groups + mixed
    assert html.count("Most frequent failures") == 3  # kept on overview pages
    assert html.count("Search through XCCDF rules") == 4  # input + aria-label, per group
    assert 'class="ro-group"' in html and 'class="ro-rule"' in html
    assert 'colspan="3"' in html  # standalone-style group rows over Title/Severity/Result


def test_standalone_style_panels_rendered(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    assert html.count("<h3>Rule results</h3>") == 3  # 2 groups + mixed
    assert html.count("<h3>Severity of failed rules</h3>") == 3
    assert 'class="badge res-fail"' in html  # single Result badge in Rule Overview


def test_rule_details_embedded_for_modal(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    assert 'id="ruleModal"' in html
    # regression: .modal's display:flex once overrode the [hidden] attribute
    assert ".modal[hidden] { display: none; }" in html
    assert html.count('class="rulelink"') > 100  # every rule title is clickable
    embedded = re.search(
        r'<script id="scapradarData" type="application/json">(.*?)</script>',
        html,
        re.DOTALL,
    )
    parsed = json.loads(embedded.group(1))
    details = parsed["rule_details"]
    assert details, "rule_details must be embedded"
    some = details["xccdf_org.ssgproject.content_rule_sshd_disable_root_login"]
    assert "root" in some["description"].lower()
    assert some["fix"]


def test_superseded_scans_annotated(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    assert html.count('class="summary-btn superseded"') == 2  # DEBIAN-12 group + mixed
    assert "older scan(s) of these hosts" in html
    assert "latest scan per host is counted (7/8)" in html
    assert "Not counted (older scans" not in html
    # newest scan listed twice, superseded one inside both expanders
    assert html.count("echo.example.invalid</a>") == 4


def test_history_legend_swatch_is_plain_square(records, corpus_dir):
    """Regression: the dashed Fail % line must not leak into its legend swatch."""
    html = render_html(build_report_data(records, corpus_dir))
    assert "lineDash: []" in html  # custom generateLabels clears the dash pattern
    assert "generateLabels" in html


def test_history_chart_rendered_only_for_multi_scan_groups(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    assert 'id="histGroup0"' in html  # DEBIAN-12 group has scans on two days
    assert 'id="histGroup1"' not in html  # DEBIAN-13 group: single day only
    assert "aggregated per day" in html


def test_render_contains_all_targets_and_views(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    for rec in records:
        assert rec.target in html
    assert 'id="modeMixed"' in html
    assert 'id="mixedWarning"' in html
    # 2 groups x (results+severity) + mixed x2 + 1 history chart
    assert html.count("<canvas") == 7


def test_render_is_self_contained(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    assert "Chart.js v" in html  # vendored library inlined
    assert 'type="application/json"' in html  # embedded dataset


def test_inlined_js_is_not_html_escaped(records, corpus_dir):
    """Regression: Jinja autoescape once silently broke charts and toggles."""
    html = render_html(build_report_data(records, corpus_dir))
    assert 'const dataEl = document.getElementById("scapradarData");' in html
    embedded = re.search(
        r'<script id="scapradarData" type="application/json">(.*?)</script>',
        html,
        re.DOTALL,
    )
    parsed = json.loads(embedded.group(1))
    assert parsed["scan_count"] == 8
    assert "<" not in embedded.group(1)  # < escaped as \u003c, no tag breakout


def test_render_escapes_hostile_titles(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    assert "<script>" in html  # chart.js only, titles must not inject more
    assert html.count("<script>") == 2  # chart.umd.js + app.js
    assert html.count("</script>") == 3  # exactly our three script elements


def test_overview_scan_tables_link_to_host_pages(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    for rec in records:
        assert f'href="{host_page_name(rec.target)}"' in html
    assert 'title="All scans of echo.example.invalid"' in html


def test_host_page_renders_scans_history_and_back_link(records, corpus_dir):
    html = render_host_html(
        build_host_data(records, corpus_dir, "echo.example.invalid")
    )
    assert "<h1>echo.example.invalid</h1>" in html
    assert 'href="overview.html"' in html and "All hosts" in html
    # same canvas ids app.js expects for a single-entry data.groups
    assert 'id="resGroup0"' in html and 'id="sevGroup0"' in html
    assert 'id="histGroup0"' in html  # per-host trend, from its two scans
    assert html.count("<canvas") == 3
    assert 'id="ruleModal"' in html  # rule details modal available here too
    assert 'id="modeMixed"' not in html  # no fleet-wide toggle on a host page
    # no "Most frequent failures" table (a host fails each rule at most once
    # in its latest scan) and no Fails counts in the severe table
    assert "Most frequent failures" not in html
    assert "Most severe failures on this host" in html
    assert ">Fails<" not in html
    # the host is not linked to its own page inside its own table
    assert 'href="host-echo-example-invalid.html"' not in html
    assert "one point per scan day" in html


def test_host_page_single_scan_has_no_trend_and_is_self_contained(
    records, corpus_dir
):
    html = render_host_html(
        build_host_data(records, corpus_dir, "golf.example.invalid")
    )
    assert 'id="histGroup0"' not in html
    assert "No trend graph yet" in html
    assert "Chart.js v" in html  # vendored library inlined
    assert html.count("</script>") == 3  # no </script> breakout either


def test_failed_rules_link_to_failures_page(records, corpus_dir):
    html = render_html(build_report_data(records, corpus_dir))
    assert 'href="rule-failures.html#rule-xccdf_' in html
    assert ">Show Hosts</a>" in html
    embedded = re.search(
        r'<script id="scapradarData" type="application/json">(.*?)</script>',
        html,
        re.DOTALL,
    )
    assert json.loads(embedded.group(1))["failures_link"] == "rule-failures.html"


def test_failures_page_lists_failing_hosts_with_anchors(records, corpus_dir):
    data = build_failures_data(records, corpus_dir)
    worst = data["groups"][0]["rules"][0]
    html = render_failures_html(data)
    assert f'id="{rule_anchor(worst["rule_id"])}"' in html
    assert 'class="rulefail"' in html
    assert 'href="host-echo-example-invalid.html"' in html  # failing hosts link on
    assert 'href="overview.html"' in html and "All hosts" in html
    assert 'id="ruleFilter"' in html
    assert "Chart.js v" in html  # self-contained like every other page
    assert html.count("</script>") == 3


def test_host_page_rules_link_to_failures_page(records, corpus_dir):
    html = render_host_html(
        build_host_data(records, corpus_dir, "echo.example.invalid")
    )
    assert 'href="rule-failures.html#rule-xccdf_' in html
