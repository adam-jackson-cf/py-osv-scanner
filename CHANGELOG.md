# Changelog

All notable changes to `py-osv-scanner` (`osv_py`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-24

### Added
- Pure-Python 3.12+ lockfile parsers with zero third-party runtime dependencies:
  - Tier 1: `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `requirements*.txt`, `package-lock.json` (v1/v2/v3), `yarn.lock` (v1 & Berry), `pnpm-lock.yaml` (v5/v6/v9), `bun.lock` (JSONC), `Cargo.lock`, `go.mod`/`go.sum`, `pom.xml`, `packages.lock.json`, `Gemfile.lock`, `composer.lock`.
  - Tier 2: `gradle.lockfile`, `buildscript-gradle.lockfile`, `mix.lock`, `pubspec.lock`, `conan.lock` (v0.4/v0.5), `renv.lock`.
- `OsvClient` for chunked `/v1/querybatch` + deduplicated concurrent `/v1/vulns/{id}` hydration, strict HTTPS & redirect validation, retries, disk TTL cache, and `ENAIBLE_OSV_API_URL`/`OSV_API_URL` mirror support.
- `OfflineOsvStore` for air-gap vulnerability scanning against local OSV ecosystem ZIP/JSON archives with PEP 440, SemVer, and Maven version range evaluation.
- Transitive alias grouping, CVSS v2.0 / v3.x / v4.0 base scoring, fixed-version extraction, and exact `osv-scanner --format json` output via `to_osv_scanner_json()`.
- Zero-dependency CLI (`py-osv-scanner` / `osv-py` / `python -m osv_py`) with `scan` and `extract` subcommands.
- Differential parity harness verified offline and live against `osv-scanner 2.7.0`.
