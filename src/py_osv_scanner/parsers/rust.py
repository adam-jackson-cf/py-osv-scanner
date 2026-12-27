"""Rust ecosystem lockfile and manifest parsers (crates.io)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

from py_osv_scanner.models import ExtractedPackage

_CARGO_VER_RE = re.compile(r"^[=~^]?\s*(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?)$")
_MAX_ANCESTOR_DEPTH = 16


def parse_cargo_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a Cargo.lock file."""
    data = tomllib.loads(content)
    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    for entry in data.get("package", []):
        if not isinstance(entry, dict):
            continue
        raw_name = entry.get("name")
        raw_version = entry.get("version")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        if not isinstance(raw_version, str) or not raw_version.strip():
            continue
        pkg = ExtractedPackage(
            ecosystem="crates.io",
            name=raw_name.strip(),
            version=raw_version.strip(),
            source_path=source_path,
        )
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            packages.append(pkg)
    return packages


def _normalize_cargo_version(raw: str) -> str:
    match = _CARGO_VER_RE.match(raw.strip())
    return match.group(1) if match else ""


def _safe_resolve(path: Path) -> Path | None:
    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError):
        return None


def _load_ancestor_workspace_deps(
    base_dir: Path,
    scan_root: Path | None,
) -> dict[str, tuple[str, str]]:
    """Collect [workspace.dependencies] from ancestor Cargo.toml files."""
    resolved: dict[str, tuple[str, str]] = {}
    root_resolved = _safe_resolve(scan_root) if scan_root is not None else None
    start = _safe_resolve(base_dir)
    if start is None or (scan_root is not None and root_resolved is None):
        return resolved
    for depth, directory in enumerate(start.parents):
        if depth >= _MAX_ANCESTOR_DEPTH:
            break
        if root_resolved is not None and not directory.is_relative_to(root_resolved):
            break
        candidate = _safe_resolve(directory / "Cargo.toml")
        if (
            candidate is not None
            and candidate.is_file()
            and (root_resolved is None or candidate.is_relative_to(root_resolved))
        ):
            try:
                ws_data = tomllib.loads(candidate.read_text(encoding="utf-8", errors="replace"))
            except (OSError, tomllib.TOMLDecodeError, ValueError):
                ws_data = None
            if isinstance(ws_data, dict):
                ws_deps = (ws_data.get("workspace") or {}).get("dependencies")
                if isinstance(ws_deps, dict):
                    for key, spec in ws_deps.items():
                        pkg_name, ver = _extract_cargo_dep_spec(str(key), spec, {})
                        if pkg_name and ver:
                            resolved.setdefault(str(key), (pkg_name, ver))
                    if resolved:
                        break
        if root_resolved is not None and directory == root_resolved:
            break
    return resolved


def _extract_cargo_dep_spec(
    dep_key: str,
    spec: Any,
    workspace_deps: dict[str, tuple[str, str]],
) -> tuple[str, str]:
    if isinstance(spec, str):
        return dep_key.strip(), _normalize_cargo_version(spec)
    if not isinstance(spec, dict):
        return "", ""
    raw_pkg = spec.get("package")
    pkg_name = raw_pkg.strip() if isinstance(raw_pkg, str) and raw_pkg.strip() else dep_key.strip()
    raw_ver = spec.get("version")
    if isinstance(raw_ver, str):
        return pkg_name, _normalize_cargo_version(raw_ver)
    if spec.get("workspace") is True and dep_key in workspace_deps:
        ws_name, ws_ver = workspace_deps[dep_key]
        return (raw_pkg.strip() if isinstance(raw_pkg, str) and raw_pkg.strip() else ws_name), ws_ver
    return "", ""


def parse_cargo_toml(
    content: str,
    source_path: str = "",
    *,
    base_dir: Path | None = None,
    scan_root: Path | None = None,
) -> list[ExtractedPackage]:
    """Parse a Cargo.toml manifest ([dependencies], [dev/build-dependencies], [workspace.dependencies])."""
    data = tomllib.loads(content)

    if base_dir is None and source_path:
        candidate = Path(source_path)
        if candidate.is_file():
            base_dir = candidate.parent

    workspace_deps: dict[str, tuple[str, str]] = {}
    own_ws = data.get("workspace")
    if isinstance(own_ws, dict) and isinstance(own_ws.get("dependencies"), dict):
        for key, spec in own_ws["dependencies"].items():
            pkg_name, ver = _extract_cargo_dep_spec(str(key), spec, {})
            if pkg_name and ver:
                workspace_deps[str(key)] = (pkg_name, ver)

    sections: list[tuple[dict[str, Any], bool]] = []
    for key, is_dev in (
        ("dependencies", False),
        ("dev-dependencies", True),
        ("build-dependencies", True),
    ):
        sec = data.get(key)
        if isinstance(sec, dict):
            sections.append((sec, is_dev))

    if isinstance(own_ws, dict) and isinstance(own_ws.get("dependencies"), dict):
        sections.append((own_ws["dependencies"], False))

    targets = data.get("target")
    if isinstance(targets, dict):
        for target_cfg in targets.values():
            if not isinstance(target_cfg, dict):
                continue
            for key, is_dev in (
                ("dependencies", False),
                ("dev-dependencies", True),
                ("build-dependencies", True),
            ):
                sec = target_cfg.get(key)
                if isinstance(sec, dict):
                    sections.append((sec, is_dev))

    needs_ancestor_ws = any(
        isinstance(spec, dict) and spec.get("workspace") is True and str(k) not in workspace_deps
        for sec, _ in sections
        for k, spec in sec.items()
    )
    if needs_ancestor_ws and base_dir is not None:
        for key, val in _load_ancestor_workspace_deps(base_dir, scan_root).items():
            workspace_deps.setdefault(key, val)

    by_identity: dict[tuple[str, str, str], ExtractedPackage] = {}
    order: list[tuple[str, str, str]] = []
    for sec, is_dev in sections:
        for raw_key, spec in sec.items():
            pkg_name, version = _extract_cargo_dep_spec(str(raw_key), spec, workspace_deps)
            if not pkg_name or not version:
                continue
            pkg = ExtractedPackage(
                ecosystem="crates.io",
                name=pkg_name,
                version=version,
                source_path=source_path,
                is_dev=is_dev,
            )
            existing = by_identity.get(pkg.identity)
            if existing is None:
                by_identity[pkg.identity] = pkg
                order.append(pkg.identity)
            elif existing.is_dev and not pkg.is_dev:
                by_identity[pkg.identity] = pkg

    return [by_identity[ident] for ident in order]
