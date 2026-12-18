"""Allow running from the source tree without installing the package:
``PYTHONPATH=src python3 -m scapradar <reports_dir>``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
