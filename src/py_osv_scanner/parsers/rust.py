"""Rust ecosystem lockfile parser (crates.io)."""

from __future__ import annotations

import tomllib

from py_osv_scanner.models import ExtractedPackage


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
