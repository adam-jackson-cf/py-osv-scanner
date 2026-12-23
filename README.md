# osv-py

Pure-Python 3.12+ lockfile parser and OSV vulnerability client with **zero third-party runtime dependencies** and differential parity verified directly against Google's `osv-scanner` Go binary.

## Why `osv-py`?

- **Zero external binaries:** Runs completely in-process as a standard pure-Python wheel on macOS, Linux, and Windows.
- **Zero runtime dependencies:** Uses only the Python 3.12+ standard library (`json`, `tomllib`, `xml.etree.ElementTree`, `urllib.request`, `ssl`, `concurrent.futures`, `zipfile`).
- **100% differential parity:** Verified offline and live against `osv-scanner 2.7.0` (`osv-scalibr 0.5.3`) across lockfile extraction, alias grouping, CVSS v2/v3.x/v4.0 scoring, and OSV-JSON output schema.
- **Enterprise mirror & air-gap ready:** Native `ENAIBLE_OSV_API_URL` / `OSV_API_URL` mirror override (with strict HTTPS and redirect validation) plus `OfflineOsvStore` for local OSV ecosystem ZIP/JSON archives.

## Supported Lockfiles & Manifests

### Tier 1
| Ecosystem (OSV) | Files |
|---|---|
| **PyPI** | `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `requirements.txt`, `requirements*.txt` |
| **npm** | `package-lock.json` (v1/v2/v3), `yarn.lock` (v1 & Berry v2+/v4+), `pnpm-lock.yaml` (v5/v6/v9), `bun.lock` (JSONC) |
| **crates.io** | `Cargo.lock` |
| **Go** | `go.mod` (`require` + `replace` directives; `go.sum` recognized and deferred to `go.mod`) |
| **Maven** | `pom.xml` (XML-entity-safe, `<properties>` interpolation & `<dependencyManagement>`) |
| **NuGet** | `packages.lock.json` |
| **RubyGems** | `Gemfile.lock` |
| **Packagist** | `composer.lock` |

### Tier 2
| Ecosystem (OSV) | Files |
|---|---|
| **Maven (Gradle)** | `gradle.lockfile`, `buildscript-gradle.lockfile` |
| **Hex (Elixir)** | `mix.lock` |
| **Pub (Dart/Flutter)** | `pubspec.lock` |
| **ConanCenter (C/C++)** | `conan.lock` (v0.4 & v0.5) |
| **CRAN (R)** | `renv.lock` |

> **Note on `bun.lockb`:** Bun's legacy binary `bun.lockb` format is explicitly unsupported and skipped with a warning. Generate Bun's text lockfile (`bun.lock`) via `bun install --save-text-lockfile`.

## Quick Start

### 1. Offline Lockfile Extraction (Zero Network)

```python
import osv_py

packages = osv_py.extract_packages("uv.lock")
for pkg in packages:
    print(pkg.ecosystem, pkg.name, pkg.version, pkg.purl)
```

### 2. Scan Explicit Lockfiles or a Directory

```python
import osv_py

# Scan specific lockfiles (compatible with osv-scanner "format:path" specs)
result = osv_py.scan_lockfiles(
    lockfiles=["uv.lock", "requirements.txt:requirements-dev.txt"],
    source_roots=["services/api"],  # scans go.mod
    base_dir=".",
)

# Exact osv-scanner --format json schema
report = osv_py.to_osv_scanner_json(result)
```

### 3. Enterprise Mirror & Air-Gap Offline Mode

```python
import osv_py

# Enterprise HTTPS mirror (also read from ENAIBLE_OSV_API_URL or OSV_API_URL)
result = osv_py.scan_directory(
    ".",
    api_base_url="https://osv-mirror.internal.corp",
)

# Fully offline scan against local OSV ecosystem archives (<db>/<Ecosystem>/all.zip or *.json)
offline_result = osv_py.scan_directory(
    ".",
    offline=True,
    offline_db_path="/var/lib/osv-db",
)
```

## Drop-In Integration for `enaible-analyzers`

`to_osv_scanner_json(result)` produces the exact `{"results": [{"source": ..., "packages": [{"package": ..., "vulnerabilities": [...], "groups": [...]}]}]}` schema consumed by `enaible-analyzers` (`src/enaible/analyzers/security/osv_scanner.py`):

```python
import osv_py

scan_result = osv_py.scan_lockfiles(
    lockfiles=scan_inputs.lockfiles,
    source_roots=scan_inputs.source_roots,
    base_dir=scan_root,
    timeout_seconds=self.config.timeout_seconds,
)
payload = osv_py.to_osv_scanner_json(scan_result)
findings = self._convert_results(payload, scan_root)
```

This eliminates the external `osv-scanner` Go binary prerequisite while preserving Enaible's centralized path discovery, exclusions, `--no-external` handling, and finding schema.

## Development & Differential Parity Verification

```bash
# Fast edit gate: ruff, mypy --strict, unit + offline parity tests
./checks/run.sh --tier edit

# Full CI gate: lint, strict typing, all tests + perf/ReDoS/XML gates, wheel build + isolated --no-deps Python 3.12 smoke test
./checks/run.sh --tier ci

# Opt-in live api.osv.dev parity against real osv-scanner 2.7.0
./checks/run.sh --tier ci --live-oracle
```

## License

MIT — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
