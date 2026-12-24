"""Allow invoking via ``python -m py_osv_scanner``."""

from __future__ import annotations

from py_osv_scanner.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
