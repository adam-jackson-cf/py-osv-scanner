"""High-level vulnerability scanning entrypoints for lockfiles and directories."""

from __future__ import annotations

import json
import os
import tomllib
import warnings
import xml.etree.ElementTree as ET
from collections.abc import Callable, Sequence
from pathlib import Path

from py_osv_scanner.client import OfflineOsvStore, OsvClient, VulnerabilitySource
from py_osv_scanner.grouping import build_advisory_groups
from py_osv_scanner.models import ExtractedPackage, PackageResult, ScanResult, SourceResult
from py_osv_scanner.parsers import (
    GO_MANIFEST_NAME,
    UnsupportedLockfileError,
    extract_packages,
    is_supported_lockfile,
    parse_lockfile_spec,
)
from py_osv_scanner.parsers.java import index_repo_poms

_PYTHON_LOCKFILE_NAMES = frozenset({"uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"})

DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "vendor",
        "target",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)


class OfflineScanError(RuntimeError):
    """Raised when offline=True is requested without an offline_db_path or custom client."""


def _resolve_source(
    *,
    client: VulnerabilitySource | None,
    offline: bool,
    offline_db_path: str | Path | None,
    api_base_url: str | None,
    timeout_seconds: float,
    cache_dir: Path | None,
) -> VulnerabilitySource:
    if client is not None:
        return client
    if offline_db_path is not None:
        return OfflineOsvStore(offline_db_path)
    if offline:
        raise OfflineScanError(
            "Offline scanning requested without 'offline_db_path' or a custom client."
        )
    return OsvClient(
        api_base_url=api_base_url,
        timeout_seconds=timeout_seconds,
        cache_dir=cache_dir,
    )


def _format_source_path(path: Path, base_dir: Path | None) -> str:
    if base_dir is None:
        return str(path)
    try:
        return path.resolve().relative_to(base_dir.resolve()).as_posix()
    except ValueError:
        return str(path)


def scan_lockfiles(
    lockfiles: Sequence[str | Path] = (),
    *,
    source_roots: Sequence[str | Path] = (),
    base_dir: str | Path | None = None,
    client: VulnerabilitySource | None = None,
    offline: bool = False,
    offline_db_path: str | Path | None = None,
    api_base_url: str | None = None,
    timeout_seconds: float = 30.0,
    cache_dir: Path | None = None,
    scan_go_mod_version: bool = False,
) -> ScanResult:
    """Scan explicit lockfiles and/or Go source roots and return a structured ScanResult."""
    root = Path(base_dir).resolve() if base_dir is not None else None
    all_specs: list[tuple[str | None, Path]] = []

    for item in lockfiles:
        fmt, raw_path = parse_lockfile_spec(str(item))
        resolved = Path(raw_path)
        if not resolved.is_absolute() and root is not None:
            resolved = (root / resolved).resolve()
        all_specs.append((fmt, resolved))

    for src_root in source_roots:
        resolved_dir = Path(src_root)
        if not resolved_dir.is_absolute() and root is not None:
            resolved_dir = (root / resolved_dir).resolve()
        go_mod = resolved_dir / GO_MANIFEST_NAME
        if go_mod.is_file():
            all_specs.append((None, go_mod))

    extracted_by_source: list[tuple[str, list[ExtractedPackage]]] = []
    all_packages: list[ExtractedPackage] = []
    collected_warnings: list[str] = []

    has_pom = any(file_path.name == "pom.xml" for _fmt, file_path in all_specs)
    repo_poms = index_repo_poms(root) if (has_pom and root is not None) else None

    for fmt, file_path in all_specs:
        display_path = _format_source_path(file_path, root)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            try:
                pkgs = extract_packages(
                    file_path,
                    parser_format=fmt,
                    source_path=display_path,
                    scan_root=root,
                    scan_go_mod_version=scan_go_mod_version,
                    _repo_poms=repo_poms,
                )
            except UnsupportedLockfileError:
                raise
            except (
                ET.ParseError,
                tomllib.TOMLDecodeError,
                json.JSONDecodeError,
                ValueError,
                UnicodeDecodeError,
            ) as exc:
                collected_warnings.append(
                    f"Skipping malformed manifest/lockfile '{display_path}': {exc}"
                )
                continue
        for item_warn in caught:
            collected_warnings.append(str(item_warn.message))
        extracted_by_source.append((display_path, pkgs))
        all_packages.extend(pkgs)

    if not all_packages:
        return ScanResult(results=(), warnings=tuple(collected_warnings))

    owns_client = client is None and offline_db_path is None and not offline
    vuln_source = _resolve_source(
        client=client,
        offline=offline,
        offline_db_path=offline_db_path,
        api_base_url=api_base_url,
        timeout_seconds=timeout_seconds,
        cache_dir=cache_dir,
    )
    try:
        vulns_by_pkg = vuln_source.query_packages(all_packages)
    finally:
        if owns_client and isinstance(vuln_source, OsvClient):
            vuln_source.close()

    source_results: list[SourceResult] = []
    for display_path, pkgs in extracted_by_source:
        pkg_results: list[PackageResult] = []
        for pkg in pkgs:
            vulns = tuple(vulns_by_pkg.get(pkg.identity, ()))
            groups = (
                build_advisory_groups(vulns, pkg.name, pkg.ecosystem) if vulns else ()
            )
            pkg_results.append(
                PackageResult(
                    package=pkg,
                    vulnerabilities=vulns,
                    groups=groups,
                )
            )
        source_results.append(
            SourceResult(
                source_path=display_path,
                source_type="lockfile",
                packages=tuple(pkg_results),
            )
        )

    return ScanResult(
        results=tuple(source_results),
        warnings=tuple(collected_warnings),
    )


def _safe_resolved_parent(path: Path) -> Path:
    try:
        return path.resolve(strict=False).parent
    except (OSError, RuntimeError):
        return path.parent


def filter_covered_manifests(paths: Sequence[Path]) -> list[Path]:
    """Suppress manifests already covered by authoritative lockfiles or project files.

    Removes:
    - ``go.sum`` when ``go.mod`` exists in the same directory
    - ``Cargo.toml`` in the same directory or a subdirectory of ``Cargo.lock``
    - ``pyproject.toml`` in the same directory or a subdirectory of a Python lockfile
      (``uv.lock``, ``poetry.lock``, ``pdm.lock``, ``Pipfile.lock``)
    - ``Directory.Packages.props`` when any ``*.csproj`` exists in the same directory
      or a subdirectory of it
    """
    normalized = [(path, _safe_resolved_parent(path)) for path in paths]
    go_mod_dirs = {parent for path, parent in normalized if path.name == GO_MANIFEST_NAME}
    cargo_lock_dirs = [parent for path, parent in normalized if path.name == "Cargo.lock"]
    python_lock_dirs = [
        parent for path, parent in normalized if path.name in _PYTHON_LOCKFILE_NAMES
    ]
    csproj_parents = [parent for path, parent in normalized if path.suffix.lower() == ".csproj"]

    filtered: list[Path] = []
    for path, parent in normalized:
        if path.name == "go.sum" and parent in go_mod_dirs:
            continue
        if path.name == "Cargo.toml" and any(
            parent.is_relative_to(lock_dir) for lock_dir in cargo_lock_dirs
        ):
            continue
        if path.name == "pyproject.toml" and any(
            parent.is_relative_to(lock_dir) for lock_dir in python_lock_dirs
        ):
            continue
        if path.name == "Directory.Packages.props" and any(
            cp_parent.is_relative_to(parent) for cp_parent in csproj_parents
        ):
            continue
        filtered.append(path)
    return filtered


def discover_lockfiles(
    directory: str | Path,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    exclude_predicate: Callable[[Path], bool] | None = None,
) -> list[Path]:
    """Discover supported lockfiles and go.mod manifests under ``directory``."""
    root = Path(directory).resolve()
    if root.is_file():
        return [root] if is_supported_lockfile(root) else []

    discovered: list[Path] = []
    for current_str, dirnames, filenames in os.walk(root, topdown=True):
        current = Path(current_str)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in excluded_dirs
            and (exclude_predicate is None or not exclude_predicate(current / d))
        )
        for fname in sorted(filenames):
            candidate = current / fname
            if not is_supported_lockfile(candidate):
                continue
            if exclude_predicate is not None and exclude_predicate(candidate):
                continue
            discovered.append(candidate)

    return filter_covered_manifests(discovered)


def scan_directory(
    directory: str | Path,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    exclude_predicate: Callable[[Path], bool] | None = None,
    client: VulnerabilitySource | None = None,
    offline: bool = False,
    offline_db_path: str | Path | None = None,
    api_base_url: str | None = None,
    timeout_seconds: float = 30.0,
    cache_dir: Path | None = None,
    scan_go_mod_version: bool = False,
) -> ScanResult:
    """Discover lockfiles under ``directory`` and scan them for vulnerabilities."""
    root = Path(directory).resolve()
    lockfiles = discover_lockfiles(
        root,
        excluded_dirs=excluded_dirs,
        exclude_predicate=exclude_predicate,
    )
    if not lockfiles:
        return ScanResult()
    return scan_lockfiles(
        lockfiles,
        base_dir=root if root.is_dir() else root.parent,
        client=client,
        offline=offline,
        offline_db_path=offline_db_path,
        api_base_url=api_base_url,
        timeout_seconds=timeout_seconds,
        cache_dir=cache_dir,
        scan_go_mod_version=scan_go_mod_version,
    )
