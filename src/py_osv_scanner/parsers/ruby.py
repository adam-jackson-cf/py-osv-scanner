"""RubyGems ecosystem lockfile parser (RubyGems)."""

from __future__ import annotations

import re

from py_osv_scanner.models import ExtractedPackage

_GEM_SPEC_RE = re.compile(r"^    ([A-Za-z0-9_.-]+)\s+\(([^)]+)\)\s*$")
_SPEC_SECTIONS = frozenset({"GEM", "GIT", "PATH"})


def _strip_platform(version: str) -> str:
    """Strip RubyGems platform suffix (e.g. '1.16.0-x86_64-linux' -> '1.16.0')."""
    if "-" in version:
        return version.split("-", 1)[0]
    return version


def parse_gemfile_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a Ruby Bundler Gemfile.lock file."""
    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []

    current_section: str | None = None
    in_specs = False

    for raw_line in content.splitlines():
        if not raw_line.strip():
            in_specs = False
            continue
        if not raw_line[0].isspace():
            current_section = raw_line.strip()
            in_specs = False
            continue
        if current_section not in _SPEC_SECTIONS:
            continue
        if raw_line.strip() == "specs:" and raw_line.startswith("  ") and not raw_line.startswith("   "):
            in_specs = True
            continue
        if not in_specs:
            continue

        match = _GEM_SPEC_RE.match(raw_line)
        if not match:
            continue
        name = match.group(1)
        version = _strip_platform(match.group(2).strip())
        pkg = ExtractedPackage(
            ecosystem="RubyGems",
            name=name,
            version=version,
            source_path=source_path,
        )
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            packages.append(pkg)
    return packages
