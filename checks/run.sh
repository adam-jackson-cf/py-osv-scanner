#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

TIER="edit"
LIVE_ORACLE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier)
      TIER="${2:-edit}"
      shift 2
      ;;
    --live-oracle)
      LIVE_ORACLE=1
      shift
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

echo "[osv-py] Running ruff check (tier=${TIER})..."
uv run ruff check src tests

echo "[osv-py] Running mypy --strict (tier=${TIER})..."
uv run mypy --strict src/osv_py

if [[ "${TIER}" == "edit" ]]; then
  echo "[osv-py] Running unit and parity test suite (tier=edit)..."
  uv run pytest -q
elif [[ "${TIER}" == "commit" || "${TIER}" == "ci" ]]; then
  echo "[osv-py] Running full test suite including performance/safety gates (tier=${TIER})..."
  uv run pytest -v

  echo "[osv-py] Building pure-Python wheel..."
  rm -rf dist
  uv build --wheel

  WHEEL="$(ls dist/osv_py-*.whl | head -n 1)"
  echo "[osv-py] Running isolated --no-deps wheel smoke test (${WHEEL})..."
  TMP_VENV="$(mktemp -d)"
  trap 'rm -rf "${TMP_VENV}"' EXIT
  uv venv --python 3.12 "${TMP_VENV}"
  uv pip install --python "${TMP_VENV}/bin/python" --no-deps "${WHEEL}"
  "${TMP_VENV}/bin/python" -c '
import tempfile
from pathlib import Path
import osv_py

with tempfile.TemporaryDirectory() as td:
    p = Path(td) / "requirements.txt"
    p.write_text("requests==2.31.0\n", encoding="utf-8")
    pkgs = osv_py.extract_packages(p)
    assert len(pkgs) == 1, pkgs
    assert (pkgs[0].ecosystem, pkgs[0].name, pkgs[0].version) == ("PyPI", "requests", "2.31.0"), pkgs
    report = osv_py.to_osv_scanner_json(osv_py.ScanResult(results=[]))
    assert report == {"results": []}
print("Isolated --no-deps wheel smoke test passed:", osv_py.__version__)
'
fi

if [[ "${LIVE_ORACLE}" -eq 1 ]]; then
  echo "[osv-py] Running opt-in live api.osv.dev oracle parity..."
  uv run pytest -v -m live_oracle tests/test_live_oracle.py
fi

echo "[osv-py] All checks passed (tier=${TIER})."
