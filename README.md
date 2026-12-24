<div align="center">

<h1>py-osv-scanner</h1>

**Pure-Python lockfile parser, CLI, and OSV vulnerability client with zero runtime dependencies and differential parity against `osv-scanner`.**

![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![CLI: py-osv-scanner](https://img.shields.io/badge/cli-py--osv--scanner-informational)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

</div>

## Quick Install

Prerequisites:

- `Python >= 3.12`
- `pip` (or `uv`)

Install the package and CLI:

```bash
pip install py-osv-scanner
```

## Quick Start

Scan the current repository for known vulnerabilities in its lockfiles:

```bash
py-osv-scanner scan .
```

This discovers supported lockfiles and `go.mod` manifests, queries the OSV batch API, merges aliased advisories into deduplicated groups with CVSS scores and fixed versions, and prints a summary table (exiting `0` when clean, `1` when vulnerabilities are found, or `2` on error).

For programmatic scanning with `osv-scanner --format json` output:

```python
import py_osv_scanner

result = py_osv_scanner.scan_directory(".")
report = py_osv_scanner.to_osv_scanner_json(result)
```

## What py-osv-scanner Does

`py-osv-scanner` replaces the external `osv-scanner` Go binary with an in-process Python library and CLI built exclusively on the Python standard library. It parses dependency lockfiles across major ecosystems, queries OSV (or a local archive) for known advisories, and produces normalized findings and `osv-scanner`-compatible JSON reports.

- **Lockfile parsers (`src/py_osv_scanner/parsers/`):** Offline, deterministic extractors for Tier 1 and Tier 2 lockfiles across PyPI, npm, crates.io, Go, Maven, NuGet, RubyGems, Packagist, Hex, Pub, ConanCenter, and CRAN.
- **OSV client and offline store (`src/py_osv_scanner/client.py`):** Chunked `/v1/querybatch` queries, concurrent `/v1/vulns/{id}` hydration with optional disk TTL caching, strict HTTPS mirror validation, and air-gap local ZIP/JSON archive evaluation.
- **Grouping, CVSS, and formatting (`src/py_osv_scanner/grouping.py`, `cvss.py`, `cvss4.py`):** Transitive alias merging, CVSS v2.0 / v3.x / v4.0 base score calculation, fixed-version extraction, and `osv-scanner` JSON serialization.
- **CLI (`src/py_osv_scanner/cli.py`):** Zero-dependency `py-osv-scanner` (and `python -m py_osv_scanner`) commands for scanning and offline dependency extraction.

## Core Concepts

- **`ExtractedPackage`:** A canonical `(ecosystem, name, version)` dependency record with Package URL (`purl`) extracted offline from a lockfile or manifest.
- **`OsvClient`:** The HTTPS batch client that queries `api.osv.dev` (or an enterprise mirror configured via `ENAIBLE_OSV_API_URL` / `OSV_API_URL`) and hydrates deduplicated advisories.
- **`OfflineOsvStore`:** An air-gap vulnerability source that evaluates extracted packages locally against downloaded OSV ecosystem ZIP/JSON archives with zero network calls.
- **`AdvisoryGroup`:** A deduplicated set of aliased OSV records (such as CVE, GHSA, PYSEC, or GO IDs) resolved to a primary ID, CVSS severity score, and fixed versions.
- **`ScanResult`:** The structured result returned by `scan_lockfiles` and `scan_directory`, convertible to `osv-scanner --format json` schema via `to_osv_scanner_json()`.

## Go Deeper

- [docs/references/supported-lockfiles.md](docs/references/supported-lockfiles.md): Complete Tier 1 and Tier 2 lockfile catalog, ecosystem names, and format caveats (including `bun.lockb`, `go.sum`, and `pom.xml` XML safety).
- [docs/references/python-api-and-offline-mode.md](docs/references/python-api-and-offline-mode.md): Programmatic API workflows, enterprise mirror configuration, air-gap offline archive layouts, and `osv-scanner` JSON integration.
- [docs/references/development-and-publishing.md](docs/references/development-and-publishing.md): Local contributor bootstrap, differential parity verification gates (`checks/run.sh`), and PyPI Trusted Publishing releases.
- [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), [LICENSE](LICENSE), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): Release history, security reporting policy, and licensing notices.
