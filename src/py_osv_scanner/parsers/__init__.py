"""Lockfile & manifest parser registry and public extraction API."""

from __future__ import annotations

import fnmatch
import warnings
from collections.abc import Callable
from pathlib import Path

from py_osv_scanner.models import ExtractedPackage
from py_osv_scanner.parsers.dotnet import parse_packages_lock_json
from py_osv_scanner.parsers.go import parse_go_mod, parse_go_sum
from py_osv_scanner.parsers.java import parse_gradle_lockfile, parse_pom_xml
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
    parse_requirements_txt,
    parse_uv_lock,
)
from py_osv_scanner.parsers.ruby import parse_gemfile_lock
from py_osv_scanner.parsers.rust import parse_cargo_lock
from py_osv_scanner.parsers.tier2 import (
    parse_conan_lock,
    parse_mix_lock,
    parse_pubspec_lock,
    parse_renv_lock,
)

ParserFn = Callable[[str, str], list[ExtractedPackage]]

REQUIREMENTS_PATTERN = "requirements*.txt"
GO_MANIFEST_NAME = "go.mod"

_EXACT_PARSERS: dict[str, ParserFn] = {
    # Tier 1 — Python
    "uv.lock": parse_uv_lock,
    "poetry.lock": parse_poetry_lock,
    "pdm.lock": parse_pdm_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "requirements.txt": parse_requirements_txt,
    # Tier 1 — JavaScript / TypeScript
    "package-lock.json": parse_package_lock_json,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock_yaml,
    "bun.lock": parse_bun_lock,
    # Tier 1 — Rust
    "Cargo.lock": parse_cargo_lock,
    # Tier 1 — Go
    "go.mod": parse_go_mod,
    "go.sum": parse_go_sum,
    # Tier 1 — Java
    "pom.xml": parse_pom_xml,
    # Tier 1 — .NET
    "packages.lock.json": parse_packages_lock_json,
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

LOCKFILE_NAMES: frozenset[str] = frozenset(_EXACT_PARSERS) | {"bun.lockb"}


class UnsupportedLockfileError(ValueError):
    """Raised when no parser matches the given lockfile name or explicit format."""


def is_supported_lockfile(path: str | Path) -> bool:
    """Return True if the filename matches a supported lockfile or manifest."""
    name = Path(path).name
    return name in LOCKFILE_NAMES or fnmatch.fnmatchcase(name, REQUIREMENTS_PATTERN)


def get_parser(filename_or_format: str) -> ParserFn | None:
    """Resolve a parser function from a filename or explicit format key."""
    base = Path(filename_or_format).name
    if base in _EXACT_PARSERS:
        return _EXACT_PARSERS[base]
    if fnmatch.fnmatchcase(base, REQUIREMENTS_PATTERN):
        return parse_requirements_txt
    return None


def parse_lockfile_spec(spec: str) -> tuple[str | None, str]:
    """Parse an osv-scanner style lockfile spec like 'requirements.txt:req-dev.txt'."""
    if ":" in spec:
        prefix, rest = spec.split(":", 1)
        # Avoid splitting Windows drive letters like C:\...
        if len(prefix) > 1 and (prefix in _EXACT_PARSERS or prefix == "bun.lockb"):
            return prefix, rest
    return None, spec


def extract_packages(
    path: str | Path,
    *,
    parser_format: str | None = None,
    content: str | None = None,
    source_path: str | None = None,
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
    if parser is parse_requirements_txt:
        return parse_requirements_txt(
            text,
            source_path=display_path,
            base_dir=file_path.parent if content is None else None,
        )
    return parser(text, display_path)


__all__ = [
    "GO_MANIFEST_NAME",
    "LOCKFILE_NAMES",
    "REQUIREMENTS_PATTERN",
    "UnsupportedLockfileError",
    "extract_packages",
    "get_parser",
    "is_supported_lockfile",
    "parse_lockfile_spec",
]
