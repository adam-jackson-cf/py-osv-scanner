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

echo "[py-osv-scanner] Running ruff check (tier=${TIER})..."
uv run ruff check src tests

echo "[py-osv-scanner] Running mypy --strict (tier=${TIER})..."
uv run mypy --strict src/py_osv_scanner

if [[ "${TIER}" == "edit" ]]; then
  echo "[py-osv-scanner] Running unit and parity test suite (tier=edit)..."
  uv run pytest -q
elif [[ "${TIER}" == "commit" || "${TIER}" == "ci" ]]; then
  echo "[py-osv-scanner] Running full test suite including performance/safety gates (tier=${TIER})..."
  uv run pytest -v

  echo "[py-osv-scanner] Building pure-Python sdist and wheel..."
  rm -rf dist
  uv build

  echo "[py-osv-scanner] Validating PyPI metadata with twine check --strict..."
  uv run twine check --strict dist/*

  echo "[py-osv-scanner] Verifying sdist and wheel contents..."
  uv run python - <<'PY'
import tarfile
import zipfile
from pathlib import Path

whl = next(Path("dist").glob("py_osv_scanner-*.whl"))
with zipfile.ZipFile(whl) as zf:
    names = set(zf.namelist())
    assert "py_osv_scanner/py.typed" in names, "Missing py.typed in wheel"
    assert any(n.endswith("licenses/LICENSE") for n in names), "Missing LICENSE in wheel"
    assert any(n.endswith("licenses/THIRD_PARTY_NOTICES.md") for n in names), "Missing THIRD_PARTY_NOTICES.md in wheel"
    assert not any("HANDOFF.md" in n for n in names), "HANDOFF.md leaked into wheel"

sdist = next(Path("dist").glob("py_osv_scanner-*.tar.gz"))
with tarfile.open(sdist, "r:gz") as tf:
    names = tf.getnames()
    assert any(n.endswith("/LICENSE") for n in names), "Missing LICENSE in sdist"
    assert any(n.endswith("/README.md") for n in names), "Missing README.md in sdist"
    assert any(n.endswith("/CHANGELOG.md") for n in names), "Missing CHANGELOG.md in sdist"
    assert not any("HANDOFF.md" in n for n in names), "HANDOFF.md leaked into sdist"
print("Archive verification passed:", whl.name, sdist.name)
PY

  for DIST_FILE in dist/py_osv_scanner-*.whl dist/py_osv_scanner-*.tar.gz; do
    echo "[py-osv-scanner] Running isolated --no-deps smoke test (${DIST_FILE})..."
    TMP_VENV="$(mktemp -d)"
    uv venv --python 3.12 "${TMP_VENV}"
    uv pip install --python "${TMP_VENV}/bin/python" --no-deps "${DIST_FILE}"
    "${TMP_VENV}/bin/py-osv-scanner" --version
    "${TMP_VENV}/bin/python" -c '
import tempfile
from pathlib import Path
import py_osv_scanner

with tempfile.TemporaryDirectory() as td:
    p = Path(td) / "requirements.txt"
    p.write_text("requests==2.31.0\n", encoding="utf-8")
    pkgs = py_osv_scanner.extract_packages(p)
    assert len(pkgs) == 1, pkgs
    assert (pkgs[0].ecosystem, pkgs[0].name, pkgs[0].version) == ("PyPI", "requests", "2.31.0"), pkgs
    report = py_osv_scanner.to_osv_scanner_json(py_osv_scanner.ScanResult(results=[]))
    assert report == {"results": []}
print("Isolated --no-deps smoke test passed:", py_osv_scanner.__version__)
'
    rm -rf "${TMP_VENV}"
  done
fi

if [[ "${LIVE_ORACLE}" -eq 1 ]]; then
  echo "[py-osv-scanner] Running opt-in live api.osv.dev oracle parity..."
  uv run pytest -v -m live_oracle tests/test_live_oracle.py
fi

echo "[py-osv-scanner] All checks passed (tier=${TIER})."
