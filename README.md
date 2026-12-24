# py-osv-scanner

Pure-Python 3.12+ lockfile parser, CLI, and OSV vulnerability client with **zero third-party runtime dependencies** and differential parity verified directly against Google's `osv-scanner` Go binary.

## Why `py-osv-scanner`?

- **Zero external binaries:** Runs completely in-process as a standard pure-Python wheel on macOS, Linux, and Windows.
- **Zero runtime dependencies:** Built exclusively on the Python 3.12+ standard library (`json`, `tomllib`, `xml.etree.ElementTree`, `urllib.request`, `ssl`, `concurrent.futures`, `zipfile`).
- **100% differential parity:** Verified offline and live against `osv-scanner 2.7.0` (`osv-scalibr 0.5.3`) across lockfile extraction, alias grouping, CVSS v2.0 / v3.x / v4.0 scoring, and OSV-JSON output schema.
- **Enterprise mirror & air-gap ready:** Native `ENAIBLE_OSV_API_URL` / `OSV_API_URL` HTTPS mirror override (with strict scheme and redirect validation) plus `OfflineOsvStore` for local OSV ecosystem ZIP/JSON archives.

## Installation

```bash
pip install py-osv-scanner
```

Or with `uv`:

```bash
uv add py-osv-scanner
# Or run the CLI directly:
uvx py-osv-scanner scan .
```

The Python import package is `py_osv_scanner`, and the console command is `py-osv-scanner`.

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

## CLI Usage

```bash
# Scan current directory (exit 0 = clean, 1 = vulnerabilities found, 2 = error)
py-osv-scanner scan .

# Scan specific lockfiles and output exact osv-scanner --format json schema
py-osv-scanner scan --lockfile uv.lock --lockfile requirements.txt:requirements-dev.txt --format json

# Air-gap offline scan using local OSV ecosystem ZIP/JSON archives
py-osv-scanner scan --offline --offline-db /var/lib/osv-db .

# Offline dependency extraction (zero network)
py-osv-scanner extract uv.lock package-lock.json --format json
```

You can also invoke the CLI via `python -m py_osv_scanner ...`.

## Python API Quick Start

### 1. Offline Lockfile Extraction (Zero Network)

```python
import py_osv_scanner

packages = py_osv_scanner.extract_packages("uv.lock")
for pkg in packages:
    print(pkg.ecosystem, pkg.name, pkg.version, pkg.purl)
```

### 2. Scan Explicit Lockfiles or a Directory

```python
import py_osv_scanner

# Scan specific lockfiles (compatible with osv-scanner "format:path" specs)
result = py_osv_scanner.scan_lockfiles(
    lockfiles=["uv.lock", "requirements.txt:requirements-dev.txt"],
    source_roots=["services/api"],  # scans go.mod
    base_dir=".",
)

# Exact osv-scanner --format json schema
report = py_osv_scanner.to_osv_scanner_json(result)
```

### 3. Enterprise Mirror & Air-Gap Offline Mode

```python
import py_osv_scanner

# Enterprise HTTPS mirror (also read from ENAIBLE_OSV_API_URL or OSV_API_URL)
result = py_osv_scanner.scan_directory(
    ".",
    api_base_url="https://osv-mirror.internal.corp",
)

# Fully offline scan against local OSV ecosystem archives (<db>/<Ecosystem>/all.zip or *.json)
offline_result = py_osv_scanner.scan_directory(
    ".",
    offline=True,
    offline_db_path="/var/lib/osv-db",
)
```

## Drop-In Integration for `enaible-analyzers`

`to_osv_scanner_json(result)` produces the exact `{"results": [{"source": ..., "packages": [{"package": ..., "vulnerabilities": [...], "groups": [...]}]}]}` schema consumed by `enaible-analyzers`:

```python
import py_osv_scanner

scan_result = py_osv_scanner.scan_lockfiles(
    lockfiles=scan_inputs.lockfiles,
    source_roots=scan_inputs.source_roots,
    base_dir=scan_root,
    timeout_seconds=self.config.timeout_seconds,
)
payload = py_osv_scanner.to_osv_scanner_json(scan_result)
findings = self._convert_results(payload, scan_root)
```

## Development & Publishing

```bash
# Fast edit gate: ruff, mypy --strict, unit + offline parity tests
./checks/run.sh --tier edit

# Full release/CI gate: lint, strict typing, all tests + perf/safety gates,
# sdist + wheel build, twine check --strict, and isolated --no-deps Python 3.12 smoke tests
./checks/run.sh --tier ci

# Opt-in live api.osv.dev parity against real osv-scanner 2.7.0
./checks/run.sh --tier ci --live-oracle
```

Releases are published automatically to PyPI via GitHub Actions **Trusted Publishing (OIDC)** when a GitHub Release is published (see [`.github/workflows/publish.yml`](https://github.com/adam-jackson-cf/py-osv-scanner/blob/main/.github/workflows/publish.yml)).

## License

MIT — see [LICENSE](https://github.com/adam-jackson-cf/py-osv-scanner/blob/main/LICENSE) and [THIRD_PARTY_NOTICES.md](https://github.com/adam-jackson-cf/py-osv-scanner/blob/main/THIRD_PARTY_NOTICES.md).
