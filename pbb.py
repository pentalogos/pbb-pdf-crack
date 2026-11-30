#!/usr/bin/env python3
"""pbb-pdf-crack 入口（等价于 `python -m pbbtool`）。"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pbbtool.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
