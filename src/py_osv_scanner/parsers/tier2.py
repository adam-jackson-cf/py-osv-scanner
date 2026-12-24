"""Tier 2 ecosystem lockfile parsers.

Supports:
- mix.lock (Elixir Hex)
- pubspec.lock (Dart / Flutter Pub)
- conan.lock (C/C++ ConanCenter v0.4 and v0.5)
- renv.lock (R CRAN)
"""

from __future__ import annotations

import json
import re

from py_osv_scanner.models import ExtractedPackage

_MIX_HEX_RE = re.compile(
    r'^\s*"(?P<dep>[^"]+)"\s*:\s*\{:hex,\s*:(?P<pkg>[A-Za-z0-9_]+),\s*"(?P<ver>[^"]+)"'
)
_MIX_GIT_RE = re.compile(r'^\s*"(?P<dep>[^"]+)"\s*:\s*\{:git,')


def _dedupe(packages: list[ExtractedPackage]) -> list[ExtractedPackage]:
    seen: set[tuple[str, str, str]] = set()
    out: list[ExtractedPackage] = []
    for pkg in packages:
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            out.append(pkg)
    return out


def parse_mix_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse an Elixir mix.lock file."""
    packages: list[ExtractedPackage] = []
    for line in content.splitlines():
        hex_match = _MIX_HEX_RE.match(line)
        if hex_match:
            packages.append(
                ExtractedPackage(
                    ecosystem="Hex",
                    name=hex_match.group("pkg"),
                    version=hex_match.group("ver"),
                    source_path=source_path,
                )
            )
            continue
        git_match = _MIX_GIT_RE.match(line)
        if git_match:
            packages.append(
                ExtractedPackage(
                    ecosystem="Hex",
                    name=git_match.group("dep"),
                    version="",
                    source_path=source_path,
                )
            )
    return _dedupe(packages)


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def parse_pubspec_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a Dart/Flutter pubspec.lock YAML file with zero dependencies."""
    packages: list[ExtractedPackage] = []
    in_packages = False
    current_key: str | None = None
    current_name: str | None = None
    current_version: str | None = None
    current_dev = False
    in_description = False

    def flush() -> None:
        nonlocal current_key, current_name, current_version, current_dev, in_description
        if current_key and current_version is not None:
            packages.append(
                ExtractedPackage(
                    ecosystem="Pub",
                    name=current_name or current_key,
                    version=current_version,
                    source_path=source_path,
                    is_dev=current_dev,
                )
            )
        current_key = current_name = current_version = None
        current_dev = False
        in_description = False

    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            if in_packages:
                flush()
            in_packages = stripped == "packages:"
            continue
        if not in_packages:
            continue
        if indent == 2 and stripped.endswith(":"):
            flush()
            current_key = _strip_quotes(stripped[:-1])
            continue
        if current_key is None:
            continue
        if indent == 4:
            in_description = False
            if stripped == "description:":
                in_description = True
            elif stripped.startswith("version:"):
                current_version = _strip_quotes(stripped.split(":", 1)[1])
            elif stripped.startswith("dependency:"):
                dep_kind = _strip_quotes(stripped.split(":", 1)[1]).lower()
                current_dev = "dev" in dep_kind
        elif indent == 6 and in_description and stripped.startswith("name:"):
            current_name = _strip_quotes(stripped.split(":", 1)[1])

    if in_packages:
        flush()
    return _dedupe(packages)


def _parse_conan_ref(ref: str) -> tuple[str, str] | None:
    """Parse Conan package reference like 'zlib/1.3.1@user/channel#rev%ts'."""
    cleaned = ref.strip().split("#", 1)[0].split("@", 1)[0]
    if "/" not in cleaned:
        return None
    name, version = cleaned.split("/", 1)
    name = name.strip()
    version = version.strip()
    if not name:
        return None
    return name, version


def parse_conan_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse Conan lockfiles (v0.4 graph_lock and v0.5 requires lists)."""
    data = json.loads(content)
    if not isinstance(data, dict):
        return []

    packages: list[ExtractedPackage] = []
    # v0.5 format
    for key, is_dev in (
        ("requires", False),
        ("build_requires", True),
        ("python_requires", False),
    ):
        refs = data.get(key)
        if not isinstance(refs, list):
            continue
        for ref in refs:
            if not isinstance(ref, str):
                continue
            parsed = _parse_conan_ref(ref)
            if parsed is None:
                continue
            name, version = parsed
            packages.append(
                ExtractedPackage(
                    ecosystem="ConanCenter",
                    name=name,
                    version=version,
                    source_path=source_path,
                    is_dev=is_dev,
                )
            )

    # v0.4 format
    graph_lock = data.get("graph_lock")
    if isinstance(graph_lock, dict):
        nodes = graph_lock.get("nodes")
        if isinstance(nodes, dict):
            for node in nodes.values():
                if not isinstance(node, dict):
                    continue
                ref = node.get("ref")
                if not isinstance(ref, str):
                    continue
                parsed = _parse_conan_ref(ref)
                if parsed is None:
                    continue
                name, version = parsed
                packages.append(
                    ExtractedPackage(
                        ecosystem="ConanCenter",
                        name=name,
                        version=version,
                        source_path=source_path,
                    )
                )

    return _dedupe(packages)


def parse_renv_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse an R renv.lock JSON file (CRAN packages)."""
    data = json.loads(content)
    if not isinstance(data, dict):
        return []
    pkgs = data.get("Packages")
    if not isinstance(pkgs, dict):
        return []

    packages: list[ExtractedPackage] = []
    for entry in pkgs.values():
        if not isinstance(entry, dict):
            continue
        source = str(entry.get("Source") or "")
        repo = str(entry.get("Repository") or "")
        if source != "Repository" or repo.upper() != "CRAN":
            continue
        name = entry.get("Package")
        version = entry.get("Version")
        if not isinstance(name, str) or not name.strip():
            continue
        if not isinstance(version, str) or not version.strip():
            continue
        packages.append(
            ExtractedPackage(
                ecosystem="CRAN",
                name=name.strip(),
                version=version.strip(),
                source_path=source_path,
            )
        )
    return _dedupe(packages)
