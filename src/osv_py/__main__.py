"""Allow invoking via ``python -m osv_py``."""

from __future__ import annotations

from osv_py.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
