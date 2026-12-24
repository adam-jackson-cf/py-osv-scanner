"""PHP / Composer ecosystem lockfile parser (Packagist)."""

from __future__ import annotations

import json

from py_osv_scanner.models import ExtractedPackage


def parse_composer_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a PHP composer.lock file."""
    data = json.loads(content)
    if not isinstance(data, dict):
        return []

    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    for section, is_dev in (("packages", False), ("packages-dev", True)):
        entries = data.get(section)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            raw_name = entry.get("name")
            raw_version = entry.get("version")
            if not isinstance(raw_name, str) or not raw_name.strip():
                continue
            version = str(raw_version).strip() if isinstance(raw_version, str) else ""
            pkg = ExtractedPackage(
                ecosystem="Packagist",
                name=raw_name.strip(),
                version=version,
                source_path=source_path,
                is_dev=is_dev,
            )
            if pkg.identity not in seen:
                seen.add(pkg.identity)
                packages.append(pkg)
    return packages
