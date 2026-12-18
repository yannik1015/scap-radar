#!/usr/bin/env python3
"""Update or check the vendored Chart.js asset.

Chart.js is vendored at src/scapradar/render/static/chart.umd.js so generated
reports work offline (see AGENTS.md). To keep it current:

    python scripts/update_chartjs.py          # update if a newer version exists
    python scripts/update_chartjs.py --check  # exit 1 if out of date
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET = REPO_ROOT / "src" / "scapradar" / "render" / "static" / "chart.umd.js"
REGISTRY_URL = "https://registry.npmjs.org/chart.js/latest"
DOWNLOAD_URL = "https://cdn.jsdelivr.net/npm/chart.js@{version}/dist/chart.umd.js"
VERSION_RE = re.compile(r"Chart\.js v(\d+\.\d+\.\d+)")


def vendored_version() -> str:
    match = VERSION_RE.search(TARGET.read_text(encoding="utf-8", errors="replace"))
    if not match:
        sys.exit(f"ERROR: cannot find 'Chart.js vX.Y.Z' header in {TARGET}")
    return match.group(1)


def latest_version() -> str:
    with urllib.request.urlopen(REGISTRY_URL, timeout=30) as response:
        return json.load(response)["version"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="only report whether the asset is outdated"
    )
    args = parser.parse_args()

    current, latest = vendored_version(), latest_version()
    print(f"vendored: {current}  latest: {latest}")
    if current == latest:
        return 0
    if args.check:
        print("OUT OF DATE - run: python scripts/update_chartjs.py")
        return 1

    download = DOWNLOAD_URL.format(version=latest)
    print(f"downloading {download}")
    with urllib.request.urlopen(download, timeout=120) as response:
        content = response.read()
    match = VERSION_RE.search(content.decode("utf-8", errors="replace"))
    if not match or match.group(1) != latest:
        sys.exit(f"ERROR: downloaded file is not Chart.js {latest}, aborting.")
    TARGET.write_bytes(content)
    print(f"updated: {current} -> {latest} (regenerate a report to smoke-test)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
