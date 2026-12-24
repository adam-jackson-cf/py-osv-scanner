"""NuGet / .NET ecosystem lockfile parser (NuGet)."""

from __future__ import annotations

import json

from py_osv_scanner.models import ExtractedPackage


def parse_packages_lock_json(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse NuGet packages.lock.json."""
    data = json.loads(content)
    if not isinstance(data, dict):
        return []
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, dict):
        return []

    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    for _framework, fw_deps in dependencies.items():
        if not isinstance(fw_deps, dict):
            continue
        for raw_name, meta in fw_deps.items():
            if not isinstance(raw_name, str) or not raw_name.strip() or not isinstance(meta, dict):
                continue
            version = str(meta.get("resolved") or "").strip()
            pkg = ExtractedPackage(
                ecosystem="NuGet",
                name=raw_name.strip(),
                version=version,
                source_path=source_path,
            )
            if pkg.identity not in seen:
                seen.add(pkg.identity)
                packages.append(pkg)
    return packages
