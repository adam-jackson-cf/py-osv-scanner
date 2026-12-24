# Development, Differential Parity, and Publishing

Use this guide when setting up a local development environment, running the differential parity gates against `osv-scanner`, or publishing a release to PyPI.

## Purpose

Document the contributor setup, tiered verification runner (`checks/run.sh`), CI matrix, and OIDC PyPI Trusted Publishing release flow.

## Preconditions

- `Python >= 3.12` and `uv` (`pyproject.toml`, `checks/run.sh`).
- Optional for differential parity tests: Google's `osv-scanner` binary on `PATH` or via `OSV_SCANNER_BIN` (`tests/oracle.py`). Tests marked `@pytest.mark.oracle` skip automatically when the binary is absent (`tests/conftest.py`).

## Steps

### 1. Bootstrap the development environment

```bash
uv sync
```

This installs the editable package along with `pytest`, `ruff`, `mypy`, and `twine` (`pyproject.toml`).

### 2. Run tiered verification gates

Use `checks/run.sh` to validate changes locally (`checks/run.sh`):

```bash
# Fast edit gate: ruff, mypy --strict, and unit/offline parity tests
./checks/run.sh --tier edit

# Full CI / release gate: lint, strict typing, full pytest suite (including
# latency/ReDoS/XML gates), sdist + wheel build, twine check --strict,
# archive checks, and isolated --no-deps Python 3.12 install smoke tests
./checks/run.sh --tier ci

# Opt-in live api.osv.dev parity against real osv-scanner
./checks/run.sh --tier ci --live-oracle
```

### 3. Publish a release to PyPI

Releases use GitHub Actions **Trusted Publishing (OIDC)** defined in `.github/workflows/release.yml`:

1. Bump `__version__` in `src/py_osv_scanner/__init__.py` (single-sourced by Hatchling via `[tool.hatch.version]` in `pyproject.toml`) and update `CHANGELOG.md`.
2. Verify locally with `./checks/run.sh --tier ci`.
3. Push to `main` and publish a GitHub Release tagged `v<version>` (for example, `v0.1.0`).
4. For dry runs to TestPyPI, trigger the **Publish to PyPI** workflow manually via `workflow_dispatch` with `target: testpypi` (`.github/workflows/release.yml`).

## What To Check

- `ruff check src tests` and `mypy --strict src/py_osv_scanner` report zero errors (`checks/run.sh`, `.github/workflows/ci.yml`).
- `uv run twine check --strict dist/*` prints `PASSED` for both `.whl` and `.tar.gz` (`checks/run.sh`).
- GitHub Actions CI passes across `ubuntu-latest` (Python `3.12`, `3.13`, `3.14`), `macos-latest` (`3.12`), and `windows-latest` (`3.12`) (`.github/workflows/ci.yml`).
- On release events, `.github/workflows/release.yml` verifies `github.event.release.tag_name == f"v{py_osv_scanner.__version__}"` before publishing with attestations.

## Related Docs

- `README.md`: Project overview and quick start.
- `docs/references/supported-lockfiles.md`: Lockfile formats verified by the differential parity suite.
