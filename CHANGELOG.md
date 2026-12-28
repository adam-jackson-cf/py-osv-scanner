# Changelog

All notable changes to `py-osv-scanner` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-28

### Added
- **Gradle build script fallback parser:** Added `parse_gradle_script` (and registered `build.gradle` / `build.gradle.kts` in `LOCKFILE_NAMES`, `extract_packages`, `discover_lockfiles`, and `scan_lockfiles`) with string-literal-aware comment stripping (including nested Kotlin `/* ... */` block comments), Groovy/Kotlin string and map/named-argument dependency notations, `ext`/`val`/`def`/`extra[...]` variable interpolation, `is_dev` test-configuration classification, and automatic suppression when sibling `gradle.lockfile` / `buildscript-gradle.lockfile` exists.
- **Unresolved Maven version warnings:** `scan_lockfiles` and `scan_directory` now emit a clear warning in `ScanResult.warnings` whenever a `pom.xml` contains Maven dependencies with unresolved or missing versions (such as from an external parent POM or BOM).
- **On-disk covering-lockfile helper for scoped scans:** Exported `has_covering_lockfile(manifest_path, scan_root, *, excluded_dirs=..., include_predicate=...)` and added optional `scan_root`/`include_predicate` support to `filter_covered_manifests` so scoped/partial scans suppress manifests covered by ancestor or sibling lockfiles (`Cargo.lock`, Python lockfiles, `gradle.lockfile`, `go.mod`, descendant `*.csproj`) without reimplementing precedence logic downstream.

## [0.3.0] - 2026-12-28

### Changed
- **Go `go.mod` `stdlib` default parity:** `parse_go_mod`, `extract_packages`, `scan_lockfiles`, `scan_directory`, and the CLI (`--scan-go-mod-version`) now default `scan_go_mod_version=False`, omitting `stdlib` by default to match Google `osv-scanner 2.7.0`'s `ScanGoModVersion = false` behavior and avoid false-positive `stdlib` alerts from minimum-language `go X.Y` directives.
- **2-part Go version normalization:** When `scan_go_mod_version=True`, 2-part `go X.Y` directives (e.g. `go 1.23`) are normalized to `X.Y.99` (`1.23.99`) matching upstream `osv-scanner`.

### Added
- **Reusable manifest coverage filter:** Exported `filter_covered_manifests(paths: Sequence[Path]) -> list[Path]` from `py_osv_scanner` and `py_osv_scanner.scanner` so consumers with custom file walkers can apply the exact same lockfile/manifest precedence rules (`Cargo.lock` -> `Cargo.toml`, Python lockfiles -> `pyproject.toml`, `*.csproj` -> `Directory.Packages.props`, `go.mod` -> `go.sum`).

## [0.2.5] - 2026-12-27

### Fixed
- **Cyclic symlink resilience in secondary manifest parsers:** Guarded `Path.resolve()` and secondary manifest reads against `(OSError, RuntimeError)` in Maven (`java.py`), `.NET` (`dotnet.py`), Rust (`rust.py`), and `requirements.txt` (`python.py`) so cyclic symlinks (which raise `RuntimeError` on Python 3.12) or unreadable includes are skipped gracefully without aborting scans.

## [0.2.4] - 2026-12-27

### Fixed
- **Offline per-ecosystem bundle loading regression:** `OfflineOsvStore._ensure_loaded` now tracks root-level loose-JSON fallback with a dedicated `_loaded_root_json` flag (reserving `_loaded_all` strictly for single-file `.zip` or top-level `all.zip` archives), fixing a `v0.2.2`/`v0.2.3` regression where querying a missing ecosystem prevented subsequent per-ecosystem `all.zip` bundles from loading.

## [0.2.3] - 2026-12-27

### Security
- **Secondary manifest symlink confinement:** Enforced resolved-file `scan_root` containment before reading secondary manifests in Maven (`index_repo_poms`), `.NET` (`_load_ancestor_build_props` and `_load_ancestor_cpm`), and Rust (`_load_ancestor_workspace_deps`) so symlinked `pom.xml`, `Directory.Packages.props`, `Directory.Build.props`, and ancestor `Cargo.toml` files escaping `scan_root` are skipped.

## [0.2.2] - 2026-12-27

### Fixed
- **Offline loose-JSON directory loading:** `OfflineOsvStore._ensure_loaded` now marks `_loaded_all = True` after loading a top-level loose-JSON directory and deduplicates indexed advisories per `(ecosystem, name)` by advisory ID, preventing repeated reloads and duplicate advisories across ecosystems.
- **Fixed-version filtering:** `fixed_versions_for_package` now filters `affected[].package.ecosystem` against the target ecosystem and skips `type == "GIT"` ranges so commit SHAs and cross-ecosystem versions are never leaked.
- **Mirror-isolated advisory disk cache:** `OsvClient._cache_path` now keys per-advisory cache files by `(api_base_url, vuln_id)` so mirrors sharing a `cache_dir` never collide.
- **CVSS v4.0 environmental/threat metric validation:** `cvss4_base_score` now validates all `_CVSS4_LEVELS` metrics (including `CR`, `IR`, `AR`, and `M*` overrides) and `E`, returning `None` instead of raising `KeyError` on invalid metric values.
- **Maven `pom.xml` duplicate-scope deduplication:** `parse_pom_xml` now deduplicates by package identity promoting `is_dev=False` over `is_dev=True` when the same dependency appears in both `test` and compile/runtime scopes.

## [0.2.1] - 2026-12-27

### Fixed
- **Go `go.mod` `stdlib` extraction:** `parse_go_mod` now extracts `stdlib` from `toolchain go<ver>` (preferred) or `go <ver>` directives, ignoring non-version `default`/`local` toolchains.
- **Online `/v1/querybatch` pagination:** `OsvClient.query_packages` now follows `next_page_token` until exhausted, deduplicates advisory IDs across pages, detects pagination loops, and atomically caches the full combined result set.
- **JavaScript lockfile parity:**
  - `javascript._dedupe` now prefers `is_dev=False` over `is_dev=True` (preventing scoped dev entries from shadowing production dependencies in `package-lock.json`).
  - `parse_package_lock_json` skips local workspace entries outside `node_modules/` while preserving nested `*/node_modules/*` dependencies.
  - `parse_bun_lock` skips non-registry protocol versions (`workspace:`, `file:`, `link:`, `git+`, etc.).
  - `parse_pnpm_lock_yaml` resolves pnpm v9 `is_dev` via BFS over `importers.*` and `snapshots:`.
- **Offline OSV range matching:** `is_version_in_range` now sorts unordered `events` by ecosystem-aware version order (handling `"0"` and `"*"` sentinels and `introduced`/`fixed`/`last_affected` tie-breaks) and rejects unpinned range/wildcard strings.
- **Maven `pom.xml` inheritance & BOMs:** Child dependency declarations now override parent declarations by `(groupId, artifactId)` without scope shadowing or version duplication; child imported BOMs override parent `<dependencyManagement>`; and `index_repo_poms` inherits parent `<properties>` (such as `${revision}`) when indexing sibling BOMs.
- **Case-insensitive NuGet & crates.io fixed-version matching:** `_package_name_matches` (and `OfflineOsvStore` indexing) now normalize `NuGet` case-insensitively and `crates.io` case-insensitively with `_` == `-`.
- **`uv.lock` workspace handling:** Skips `source = { editable = ... }` local workspace packages and excludes dev `optional-dependencies` from production BFS adjacency in multi-member workspaces.
- **Workspace lockfile discovery:** `discover_lockfiles` now suppresses nested `Cargo.toml` under ancestor `Cargo.lock` and nested `pyproject.toml` under ancestor Python lockfiles (`uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`).
- **`.NET` `Directory.Build.props` support:** `.csproj` and standalone `Directory.Packages.props` parsers now load MSBuild `<PropertyGroup>` properties from ancestor `Directory.Build.props` files within `scan_root` with child-overrides-parent precedence.
- **Per-file parse-error resilience:** `scan_lockfiles` now catches per-file XML/TOML/JSON/value decode errors, records a warning naming the offending file, and continues scanning remaining lockfiles/manifests.
- **NuGet/Maven/Gradle version range normalization:** Unwraps single exact-pin brackets (`[13.0.3]` -> `13.0.3`) and rejects/blanks unpinned ranges and wildcards (`[a,b)`, `*`, `+`, `<`, `>`) across `.csproj`, `Directory.Packages.props`, `pom.xml`, and Gradle version catalogs.
- **`requirements.txt` `-r` confinement:** `extract_packages` now forwards `scan_root` to `parse_requirements_txt`, skipping `-r`/`--requirement` targets that resolve outside `scan_root`.

## [0.2.0] - 2026-12-27

### Added
- Keep-alive HTTP/HTTPS connection pooling (`close()` and context-manager support) in `OsvClient`, preserving strict redirect validation (blocking cross-host/scheme-downgrade redirects and never resending `POST` on `301`/`302`).
- Proxy (`HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`) and `NO_PROXY`/`no_proxy` bypass support (domain suffix, port, CIDR, and wildcard matching).
- Atomic temp-file + `os.replace` disk cache writes safe under `ThreadPoolExecutor` concurrency, plus TTL disk caching for `/v1/querybatch` responses.
- Maven multi-module `<parent><relativePath>` inheritance and `<scope>import</scope><type>pom</type>` sibling BOM resolution with multi-pass `${prop}` interpolation.
- Manifest parsers for `.csproj` + ancestor `Directory.Packages.props` (`$(Prop)` interpolation, `VersionOverride`, `<Version>` child elements, `<GlobalPackageReference>`), Gradle `libs.versions.toml` / `*.versions.toml`, `Cargo.toml` (`[dependencies]`, `[dev/build-dependencies]`, `[workspace.dependencies]`, `{ workspace = true }`), and `pyproject.toml` (PEP 621, PEP 735 `dependency-groups`, and Poetry groups).
- `is_dev` graph propagation in `parse_uv_lock` from workspace `dev-dependencies` / `metadata.requires-dev`.
- Expanded upstream-oracle parity tests: 4-tuple `(ecosystem, name, version, is_dev)` verification, directory-mode multi-module/manifest oracle fixtures, CVSS v4.0 + CVSS v2.0 `max_severity` parity, and HTTP client pooling/proxy/redirect/atomic-cache tests.

## [0.1.0] - 2026-12-24

### Added
- Pure-Python 3.12+ lockfile parsers with zero third-party runtime dependencies:
  - Tier 1: `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `requirements*.txt`, `package-lock.json` (v1/v2/v3), `yarn.lock` (v1 & Berry), `pnpm-lock.yaml` (v5/v6/v9), `bun.lock` (JSONC), `Cargo.lock`, `go.mod`/`go.sum`, `pom.xml`, `packages.lock.json`, `Gemfile.lock`, `composer.lock`.
  - Tier 2: `gradle.lockfile`, `buildscript-gradle.lockfile`, `mix.lock`, `pubspec.lock`, `conan.lock` (v0.4/v0.5), `renv.lock`.
- `OsvClient` for chunked `/v1/querybatch` + deduplicated concurrent `/v1/vulns/{id}` hydration, strict HTTPS & redirect validation, retries, disk TTL cache, and `ENAIBLE_OSV_API_URL`/`OSV_API_URL` mirror support.
- `OfflineOsvStore` for air-gap vulnerability scanning against local OSV ecosystem ZIP/JSON archives with PEP 440, SemVer, and Maven version range evaluation.
- Transitive alias grouping, CVSS v2.0 / v3.x / v4.0 base scoring, fixed-version extraction, and exact `osv-scanner --format json` output via `to_osv_scanner_json()`.
- Zero-dependency CLI (`py-osv-scanner` / `python -m py_osv_scanner`) with `scan` and `extract` subcommands.
- Differential parity harness verified offline and live against `osv-scanner 2.7.0`.
