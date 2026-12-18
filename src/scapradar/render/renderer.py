"""Render the HTML pages (overview + one page per host).

Everything (CSS, Chart.js, app.js, data JSON) is inlined so each output is a
single portable HTML file that also degrades to readable tables without JS.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..aggregate import rule_anchor

_TEMPLATE_DIR = Path(__file__).parent / "templates"
_STATIC_DIR = Path(__file__).parent / "static"


@lru_cache(maxsize=8)
def _static(name: str) -> str:
    return (_STATIC_DIR / name).read_text(encoding="utf-8")


def _render(template_name: str, data: dict) -> str:
    env = Environment(
        loader=FileSystemLoader(_TEMPLATE_DIR),
        autoescape=select_autoescape(["html", "j2"]),
    )
    env.globals["rule_anchor"] = rule_anchor
    template = env.get_template(template_name)
    # < is unicode-escaped so titles can never contain a </script> sequence.
    data_json = json.dumps(data).replace("<", "\\u003c")
    return template.render(
        data=data,
        data_json=data_json,
        css=_static("style.css"),
        app_js=_static("app.js"),
        chart_js=_static("chart.umd.js"),
    )


def render_html(data: dict) -> str:
    """The fleet overview page."""
    return _render("overview.html.j2", data)


def render_host_html(data: dict) -> str:
    """A single host's page (see aggregate.build_host_data)."""
    return _render("host.html.j2", data)


def render_failures_html(data: dict) -> str:
    """The "hosts that failed this rule" page (see aggregate.build_failures_data)."""
    return _render("failures.html.j2", data)
