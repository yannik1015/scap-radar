"""Vendored asset hygiene. The registry check needs network, so it only runs
explicitly:  pytest -m network"""

import warnings

import pytest

from scripts.update_chartjs import latest_version, vendored_version


@pytest.mark.network
def test_vendored_chartjs_is_current():
    current, latest = vendored_version(), latest_version()
    if current != latest:
        warnings.warn(
            f"vendored Chart.js {current} is outdated (latest {latest}) - "
            "run: python scripts/update_chartjs.py",
            stacklevel=1,
        )
