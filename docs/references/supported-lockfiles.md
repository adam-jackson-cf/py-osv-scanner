# Supported Lockfiles and Manifests

Use this catalog when you need the exact list of lockfiles, OSV ecosystem names, and format-specific caveats supported by `py-osv-scanner`.

## Tier 1 Formats

| File / Pattern | OSV Ecosystem | Parser details | Evidence source |
| --- | --- | --- | --- |
| `uv.lock` | `PyPI` | TOML parser (`tomllib`); skips `virtual` sources, normalizes PEP 503 names, includes versionless editable entries, and populates `is_dev` from workspace `dev-dependencies`. | `src/py_osv_scanner/parsers/python.py` |
| `poetry.lock` | `PyPI` | TOML parser; normalizes PEP 503 names and tracks `dev` category/groups. | `src/py_osv_scanner/parsers/python.py` |
| `pdm.lock` | `PyPI` | TOML parser; normalizes PEP 503 names and tracks non-default groups. | `src/py_osv_scanner/parsers/python.py` |
| `Pipfile.lock` | `PyPI` | JSON parser (`default` and `develop` sections); strips leading `==` and skips unpinned `*`. | `src/py_osv_scanner/parsers/python.py` |
| `requirements.txt`, `requirements*.txt` | `PyPI` | Follows `-r`/`--requirement` includes (depth-capped), handles continuations, markers, hashes, extras, and `==`/`===`/`>=`/`<=`/`~=`. | `src/py_osv_scanner/parsers/python.py` |
| `pyproject.toml` | `PyPI` | PEP 621 (`[project.dependencies]`, `[project.optional-dependencies]`), PEP 735 `[dependency-groups]`, and Poetry groups (`is_dev` aware); skipped during directory discovery when a Python lockfile exists in the same directory. | `src/py_osv_scanner/parsers/python.py` |
| `package-lock.json` | `npm` | Supports lockfile v1 (`dependencies` tree with `npm:` aliases) and v2/v3 (`packages` map, ignoring root `""` and `link: true`). | `src/py_osv_scanner/parsers/javascript.py` |
| `yarn.lock` | `npm` | Supports Yarn v1 classic and Yarn Berry (v2+/v4+), including `npm:` aliases and `patch:` protocols while skipping `workspace:`. | `src/py_osv_scanner/parsers/javascript.py` |
| `pnpm-lock.yaml` | `npm` | Zero-dependency parser for lockfile v5, v6, and v9 `packages:` entries with peer-dependency suffix stripping. | `src/py_osv_scanner/parsers/javascript.py` |
| `bun.lock` | `npm` | String-aware JSONC parser (strips `//`, `/* */` comments and trailing commas). | `src/py_osv_scanner/parsers/javascript.py` |
| `Cargo.lock` | `crates.io` | TOML parser extracting all `[[package]]` entries. | `src/py_osv_scanner/parsers/rust.py` |
| `Cargo.toml` | `crates.io` | Parses `[dependencies]`, `[dev/build-dependencies]`, `[workspace.dependencies]`, and `{ workspace = true }`; skipped during directory discovery when `Cargo.lock` exists in the same directory. | `src/py_osv_scanner/parsers/rust.py` |
| `go.mod` | `Go` | Parses single-line and block `require` and `replace` directives, stripping leading `v` from versions. | `src/py_osv_scanner/parsers/go.py` |
| `pom.xml` | `Maven` | Rejects `<!DOCTYPE`/`<!ENTITY`; resolves `<properties>`, `<parent><relativePath>`, `<dependencyManagement>`, and `<scope>import</scope><type>pom</type>` sibling BOMs with multi-pass `${prop}` interpolation. | `src/py_osv_scanner/parsers/java.py` |
| `libs.versions.toml`, `*.versions.toml` | `Maven` | Gradle Version Catalog TOML parser supporting `[versions]` (plain strings and rich constraints) and `[libraries]` (`version.ref`, `module`, `group`+`name`, and `g:a:v` shorthand). | `src/py_osv_scanner/parsers/java.py` |
| `packages.lock.json` | `NuGet` | JSON parser across all target frameworks, deduplicating `resolved` versions. | `src/py_osv_scanner/parsers/dotnet.py` |
| `*.csproj`, `Directory.Packages.props` | `NuGet` | XML-safe MSBuild parser supporting `$(Prop)` interpolation, `VersionOverride`, `<Version>` child elements, and ancestor `Directory.Packages.props` Central Package Management. | `src/py_osv_scanner/parsers/dotnet.py` |
| `Gemfile.lock` | `RubyGems` | Parses `GEM`, `GIT`, and `PATH` `specs:` sections and strips platform suffixes (e.g., `-x86_64-linux`). | `src/py_osv_scanner/parsers/ruby.py` |
| `composer.lock` | `Packagist` | JSON parser reading `packages` and `packages-dev` while preserving version strings as written. | `src/py_osv_scanner/parsers/php.py` |

## Tier 2 Formats

| File | OSV Ecosystem | Parser details | Evidence source |
| --- | --- | --- | --- |
| `gradle.lockfile`, `buildscript-gradle.lockfile` | `Maven` | Parses `group:artifact:version=configs` lines and skips `empty=`. | `src/py_osv_scanner/parsers/java.py` |
| `mix.lock` | `Hex` | Parses `:hex` and `:git` tuple entries. | `src/py_osv_scanner/parsers/tier2.py` |
| `pubspec.lock` | `Pub` | Zero-dependency YAML parser for `packages:` blocks. | `src/py_osv_scanner/parsers/tier2.py` |
| `conan.lock` | `ConanCenter` | Supports v0.4 (`graph_lock.nodes`) and v0.5 (`requires`, `build_requires`, `python_requires`). | `src/py_osv_scanner/parsers/tier2.py` |
| `renv.lock` | `CRAN` | JSON parser extracting packages with `Source == "Repository"` and `Repository == "CRAN"`. | `src/py_osv_scanner/parsers/tier2.py` |

## Notes

- **`bun.lockb` is unsupported:** Binary Bun lockfiles emit a `UserWarning` and return no packages. Generate a text lockfile (`bun.lock`) with `bun install --save-text-lockfile` (`src/py_osv_scanner/parsers/__init__.py`).
- **`go.sum` defers to `go.mod`:** Matching `osv-scanner 2.7.0`, standalone `go.sum` files yield no packages; `discover_lockfiles` skips `go.sum` whenever `go.mod` is present in the same directory (`src/py_osv_scanner/parsers/go.py`, `src/py_osv_scanner/scanner.py`).
- **Explicit format prefixes:** Both the CLI (`--lockfile`) and `extract_packages` / `scan_lockfiles` accept `osv-scanner`-style `format:path` specs such as `requirements.txt:requirements-dev.txt` (`src/py_osv_scanner/parsers/__init__.py`).
- **XML safety:** `pom.xml`, `*.csproj`, and `Directory.Packages.props` inputs containing `<!DOCTYPE` or `<!ENTITY` declarations raise `ValueError` to prevent XML entity expansion attacks (`src/py_osv_scanner/parsers/java.py`, `src/py_osv_scanner/parsers/dotnet.py`).
