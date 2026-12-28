"""Lockfile & manifest parser registry and public extraction API."""

from __future__ import annotations

import fnmatch
import warnings
from collections.abc import Callable
from pathlib import Path

from py_osv_scanner.models import ExtractedPackage
from py_osv_scanner.parsers.dotnet import (
    parse_csproj,
    parse_directory_packages_props,
    parse_packages_lock_json,
)
from py_osv_scanner.parsers.go import parse_go_mod, parse_go_sum
from py_osv_scanner.parsers.java import (
    GRADLE_LOCKFILE_NAMES,
    GRADLE_SCRIPT_NAMES,
    parse_gradle_lockfile,
    parse_gradle_script,
    parse_gradle_version_catalog,
    parse_pom_xml,
)
from py_osv_scanner.parsers.javascript import (
    parse_bun_lock,
    parse_package_lock_json,
    parse_pnpm_lock_yaml,
    parse_yarn_lock,
)
from py_osv_scanner.parsers.php import parse_composer_lock
from py_osv_scanner.parsers.python import (
    parse_pdm_lock,
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_pyproject_toml,
    parse_requirements_txt,
    parse_uv_lock,
)
from py_osv_scanner.parsers.ruby import parse_gemfile_lock
from py_osv_scanner.parsers.rust import parse_cargo_lock, parse_cargo_toml
from py_osv_scanner.parsers.tier2 import (
    parse_conan_lock,
    parse_mix_lock,
    parse_pubspec_lock,
    parse_renv_lock,
)

ParserFn = Callable[[str, str], list[ExtractedPackage]]

REQUIREMENTS_PATTERN = "requirements*.txt"
CSPROJ_PATTERN = "*.csproj"
GRADLE_CATALOG_PATTERN = "*.versions.toml"
GO_MANIFEST_NAME = "go.mod"

_EXACT_PARSERS: dict[str, ParserFn] = {
    # Tier 1 — Python
    "uv.lock": parse_uv_lock,
    "poetry.lock": parse_poetry_lock,
    "pdm.lock": parse_pdm_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "requirements.txt": parse_requirements_txt,
    "pyproject.toml": parse_pyproject_toml,
    # Tier 1 — JavaScript / TypeScript
    "package-lock.json": parse_package_lock_json,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock_yaml,
    "bun.lock": parse_bun_lock,
    # Tier 1 — Rust
    "Cargo.lock": parse_cargo_lock,
    "Cargo.toml": parse_cargo_toml,
    # Tier 1 — Go
    "go.mod": parse_go_mod,
    "go.sum": parse_go_sum,
    # Tier 1 — Java / Gradle
    "pom.xml": parse_pom_xml,
    "libs.versions.toml": parse_gradle_version_catalog,
    "build.gradle": parse_gradle_script,
    "build.gradle.kts": parse_gradle_script,
    # Tier 1 — .NET
    "packages.lock.json": parse_packages_lock_json,
    "Directory.Packages.props": parse_directory_packages_props,
    # Tier 1 — Ruby
    "Gemfile.lock": parse_gemfile_lock,
    # Tier 1 — PHP
    "composer.lock": parse_composer_lock,
    # Tier 2
    "gradle.lockfile": parse_gradle_lockfile,
    "buildscript-gradle.lockfile": parse_gradle_lockfile,
    "mix.lock": parse_mix_lock,
    "pubspec.lock": parse_pubspec_lock,
    "conan.lock": parse_conan_lock,
    "renv.lock": parse_renv_lock,
}

_FORMAT_ALIASES: dict[str, ParserFn] = {
    "csproj": parse_csproj,
    ".csproj": parse_csproj,
}

LOCKFILE_NAMES: frozenset[str] = frozenset(_EXACT_PARSERS) | {"bun.lockb"}


class UnsupportedLockfileError(ValueError):
    """Raised when no parser matches the given lockfile name or explicit format."""


def is_supported_lockfile(path: str | Path) -> bool:
    """Return True if the filename matches a supported lockfile or manifest."""
    name = Path(path).name
    if name in LOCKFILE_NAMES:
        return True
    if fnmatch.fnmatchcase(name, REQUIREMENTS_PATTERN):
        return True
    if name.lower().endswith(".csproj"):
        return True
    return fnmatch.fnmatchcase(name, GRADLE_CATALOG_PATTERN)


def get_parser(filename_or_format: str) -> ParserFn | None:
    """Resolve a parser function from a filename or explicit format key."""
    base = Path(filename_or_format).name
    if base in _EXACT_PARSERS:
        return _EXACT_PARSERS[base]
    if base.lower() in _FORMAT_ALIASES:
        return _FORMAT_ALIASES[base.lower()]
    if fnmatch.fnmatchcase(base, REQUIREMENTS_PATTERN):
        return parse_requirements_txt
    if base.lower().endswith(".csproj"):
        return parse_csproj
    if fnmatch.fnmatchcase(base, GRADLE_CATALOG_PATTERN):
        return parse_gradle_version_catalog
    return None


def parse_lockfile_spec(spec: str) -> tuple[str | None, str]:
    """Parse an osv-scanner style lockfile spec like 'requirements.txt:req-dev.txt'."""
    if ":" in spec:
        prefix, rest = spec.split(":", 1)
        # Avoid splitting Windows drive letters like C:\...
        if len(prefix) > 1 and (
            prefix in _EXACT_PARSERS
            or prefix.lower() in _FORMAT_ALIASES
            or prefix == "bun.lockb"
        ):
            return prefix, rest
    return None, spec


def extract_packages(
    path: str | Path,
    *,
    parser_format: str | None = None,
    content: str | None = None,
    source_path: str | None = None,
    scan_root: str | Path | None = None,
    scan_go_mod_version: bool = False,
    _repo_poms: dict[str, Path] | None = None,
) -> list[ExtractedPackage]:
    """Extract canonical dependencies from a lockfile or manifest offline.

    Accepts either a plain path or an osv-scanner style ``format:path`` spec
    (e.g., ``requirements.txt:requirements-dev.txt``).
    """
    raw_spec = str(path)
    explicit_fmt, resolved_str = parse_lockfile_spec(raw_spec)
    fmt = parser_format or explicit_fmt
    file_path = Path(resolved_str)
    display_path = source_path if source_path is not None else str(file_path)

    target_name = fmt or file_path.name
    if Path(target_name).name == "bun.lockb":
        warnings.warn(
            f"Binary Bun lockfile '{display_path}' (bun.lockb) is unsupported; "
            "convert to text 'bun.lock' via 'bun install --save-text-lockfile'.",
            UserWarning,
            stacklevel=2,
        )
        return []

    parser = get_parser(target_name)
    if parser is None:
        raise UnsupportedLockfileError(
            f"Unsupported lockfile or manifest format: '{target_name}'"
        )

    text = (
        content
        if content is not None
        else file_path.read_text(encoding="utf-8", errors="replace")
    )
    base_dir = file_path.parent if content is None else None
    resolved_scan_root = Path(scan_root).resolve(strict=False) if scan_root is not None else None

    if parser is parse_requirements_txt:
        return parse_requirements_txt(
            text,
            source_path=display_path,
            base_dir=base_dir,
            scan_root=resolved_scan_root,
        )
    if parser is parse_pom_xml:
        return parse_pom_xml(
            text,
            source_path=display_path,
            base_dir=base_dir,
            scan_root=resolved_scan_root,
            repo_poms=_repo_poms,
        )
    if parser is parse_csproj:
        return parse_csproj(
            text,
            source_path=display_path,
            base_dir=base_dir,
            scan_root=resolved_scan_root,
        )
    if parser is parse_directory_packages_props:
        return parse_directory_packages_props(
            text,
            source_path=display_path,
            base_dir=base_dir,
            scan_root=resolved_scan_root,
        )
    if parser is parse_cargo_toml:
        return parse_cargo_toml(
            text,
            source_path=display_path,
            base_dir=base_dir,
            scan_root=resolved_scan_root,
        )
    if parser is parse_go_mod:
        return parse_go_mod(
            text,
            source_path=display_path,
            scan_go_mod_version=scan_go_mod_version,
        )
    return parser(text, display_path)


__all__ = [
    "CSPROJ_PATTERN",
    "GO_MANIFEST_NAME",
    "GRADLE_CATALOG_PATTERN",
    "GRADLE_LOCKFILE_NAMES",
    "GRADLE_SCRIPT_NAMES",
    "LOCKFILE_NAMES",
    "REQUIREMENTS_PATTERN",
    "UnsupportedLockfileError",
    "extract_packages",
    "get_parser",
    "is_supported_lockfile",
    "parse_gradle_script",
    "parse_lockfile_spec",
]
