"""Core data models for py-osv-scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

_ECOSYSTEM_TO_PURL_TYPE: dict[str, str] = {
    "PyPI": "pypi",
    "npm": "npm",
    "crates.io": "cargo",
    "Go": "golang",
    "Maven": "maven",
    "NuGet": "nuget",
    "RubyGems": "gem",
    "Packagist": "composer",
    "Hex": "hex",
    "Pub": "pub",
    "ConanCenter": "conan",
    "CRAN": "cran",
}


def build_purl(ecosystem: str, name: str, version: str) -> str:
    """Build a Package URL (PURL) matching osv-scanner conventions."""
    purl_type = _ECOSYSTEM_TO_PURL_TYPE.get(ecosystem, ecosystem.lower())
    if ecosystem == "Maven" and ":" in name:
        group_id, artifact_id = name.split(":", 1)
        encoded_name = f"{quote(group_id, safe='.-_')}/{quote(artifact_id, safe='.-_')}"
    elif ecosystem == "npm" and name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        encoded_name = f"{quote(scope, safe='')}/{quote(pkg, safe='.-_')}"
    elif ecosystem in ("Go", "Packagist"):
        encoded_name = "/".join(quote(part, safe=".-_") for part in name.split("/"))
    else:
        encoded_name = quote(name, safe=".-_")

    if version:
        encoded_version = quote(version, safe=".-_+:~")
        return f"pkg:{purl_type}/{encoded_name}@{encoded_version}"
    return f"pkg:{purl_type}/{encoded_name}"


@dataclass(frozen=True)
class ExtractedPackage:
    """Canonical dependency extracted from a lockfile or manifest."""

    ecosystem: str
    name: str
    version: str
    source_path: str = ""
    is_dev: bool = False
    purl: str = ""
    commit: str | None = None

    def __post_init__(self) -> None:
        if not self.purl and self.ecosystem and self.name:
            object.__setattr__(
                self, "purl", build_purl(self.ecosystem, self.name, self.version)
            )

    @property
    def identity(self) -> tuple[str, str, str]:
        """Return canonical (ecosystem, name, version) tuple."""
        return (self.ecosystem, self.name, self.version)


@dataclass(frozen=True)
class AdvisoryGroup:
    """Deduplicated group of aliased OSV advisories for a package."""

    ids: tuple[str, ...]
    aliases: tuple[str, ...]
    primary_id: str
    max_severity: str
    cvss_score: float | None
    severity: str
    severity_source: str
    fixed_versions: tuple[str, ...]
    vulnerabilities: tuple[dict[str, Any], ...] = field(repr=False)


@dataclass(frozen=True)
class PackageResult:
    """Scan result for a single extracted package."""

    package: ExtractedPackage
    vulnerabilities: tuple[dict[str, Any], ...] = ()
    groups: tuple[AdvisoryGroup, ...] = ()


@dataclass(frozen=True)
class SourceResult:
    """Scan results grouped by lockfile or manifest source."""

    source_path: str
    source_type: str = "lockfile"
    packages: tuple[PackageResult, ...] = ()


@dataclass(frozen=True)
class ScanResult:
    """Top-level vulnerability scan result."""

    results: tuple[SourceResult, ...] = ()
    warnings: tuple[str, ...] = ()
