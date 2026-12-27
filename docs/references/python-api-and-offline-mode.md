# Python API, Enterprise Mirrors, and Air-Gap Offline Mode

Use this guide when integrating `py-osv-scanner` into Python tooling, pointing scans at an internal HTTPS OSV mirror, or running fully offline scans without network access.

## Purpose

Explain the programmatic scanning entrypoints, mirror URL precedence, offline archive directory layouts, and `osv-scanner` JSON schema output.

## Preconditions

- `py-osv-scanner` installed in a Python 3.12+ environment (`pyproject.toml`).
- For offline scans: local OSV ecosystem ZIP or JSON vulnerability archives on disk (`src/py_osv_scanner/client.py`).

## Steps

### 1. Extract lockfile dependencies offline

```python
import py_osv_scanner

packages = py_osv_scanner.extract_packages("uv.lock")
for pkg in packages:
    print(pkg.ecosystem, pkg.name, pkg.version, pkg.purl)
```

Or via CLI with zero network access (`src/py_osv_scanner/cli.py`):

```bash
py-osv-scanner extract uv.lock package-lock.json --format json
```

### 2. Scan explicit lockfiles or Go module roots

Use `scan_lockfiles` when your caller manages its own path discovery and exclusions (`src/py_osv_scanner/scanner.py`):

```python
import py_osv_scanner

scan_result = py_osv_scanner.scan_lockfiles(
    lockfiles=["uv.lock", "requirements.txt:requirements-dev.txt"],
    source_roots=["services/api"],  # scans services/api/go.mod
    base_dir=".",
    timeout_seconds=30.0,
)
payload = py_osv_scanner.to_osv_scanner_json(scan_result)
```

`to_osv_scanner_json()` returns `{"results": [{"source": ..., "packages": [{"package": ..., "vulnerabilities": [...], "groups": [...]}]}]}` (or `{"results": []}` when clean). Pass `include_all_packages=True` to include clean packages as well (`src/py_osv_scanner/grouping.py`).

### 3. Configure an enterprise HTTPS mirror

`OsvClient` resolves the base API URL in order (`src/py_osv_scanner/client.py`):

1. Explicit `api_base_url` argument (or `--api-url` CLI flag)
2. `ENAIBLE_OSV_API_URL` environment variable
3. `OSV_API_URL` environment variable
4. Default `https://api.osv.dev`

Non-HTTPS URLs are rejected unless pointing to `localhost`, `127.0.0.1`, or `::1`, and cross-host or scheme-downgrade redirects raise `OsvClientError`.

```python
import py_osv_scanner

result = py_osv_scanner.scan_directory(
    ".",
    api_base_url="https://osv-mirror.internal.corp",
)
```

### 4. Run fully offline against local OSV archives

`OfflineOsvStore` loads local vulnerability data from any of these layouts (`src/py_osv_scanner/client.py`):

- `<db_path>/<Ecosystem>/all.zip` (official GCS OSV bundle layout)
- `<db_path>/<Ecosystem>.zip`
- `<db_path>/<Ecosystem>/*.json`
- `<db_path>/all.zip` or loose `<db_path>/*.json`

```python
import py_osv_scanner

result = py_osv_scanner.scan_directory(
    ".",
    offline=True,
    offline_db_path="./osv-db",
)
```

Or via CLI (`src/py_osv_scanner/cli.py`):

```bash
py-osv-scanner scan --offline --offline-db ./osv-db --format json .
```

Calling `scan_lockfiles(..., offline=True)` or `--offline` without `offline_db_path` raises `OfflineScanError` (CLI exit code `2`).

## What To Check

- `payload["results"]` is a list matching the `osv-scanner --format json` schema, with `groups[].max_severity` populated from CVSS v2.0 / v3.x / v4.0 vectors (`src/py_osv_scanner/grouping.py`).
- `AdvisoryGroup.fixed_versions` contains sorted fixed version strings from `affected[].ranges[].events[].fixed` (`src/py_osv_scanner/grouping.py`).
- Disk caching can be enabled with `cache_dir=Path(...)` (or `--cache-dir`) to atomically cache both `/v1/querybatch` responses and hydrated `/v1/vulns/{id}` records within `cache_ttl_seconds` (`src/py_osv_scanner/client.py`).
- `OsvClient` pools keep-alive HTTP/HTTPS connections (supporting `with OsvClient(...) as client:` and `client.close()`) and honors `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` alongside `NO_PROXY`/`no_proxy` (`src/py_osv_scanner/client.py`).

## Related Docs

- `README.md`: Quick install, quick start, and core concepts.
- `docs/references/supported-lockfiles.md`: Exact supported lockfiles and parser caveats.
