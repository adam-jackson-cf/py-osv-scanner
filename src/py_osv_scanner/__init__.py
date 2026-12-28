"""Pure-Python lockfile parser and OSV vulnerability client."""

from __future__ import annotations

from py_osv_scanner.client import (
    DEFAULT_OSV_API_URL,
    OfflineOsvStore,
    OsvClient,
    OsvClientError,
    VulnerabilitySource,
    resolve_api_base_url,
    validate_api_base_url,
)
from py_osv_scanner.cvss import (
    cvss2_base_score,
    cvss3_base_score,
    cvss4_base_score,
    cvss_score_to_severity,
    cvss_vector_base_score,
)
from py_osv_scanner.grouping import (
    build_advisory_groups,
    fixed_versions_for_package,
    group_severity,
    primary_advisory_id,
    to_osv_scanner_json,
    union_by_alias,
)
from py_osv_scanner.models import (
    AdvisoryGroup,
    ExtractedPackage,
    PackageResult,
    ScanResult,
    SourceResult,
    build_purl,
)
from py_osv_scanner.parsers import (
    CSPROJ_PATTERN,
    GO_MANIFEST_NAME,
    GRADLE_CATALOG_PATTERN,
    GRADLE_LOCKFILE_NAMES,
    GRADLE_SCRIPT_NAMES,
    LOCKFILE_NAMES,
    REQUIREMENTS_PATTERN,
    UnsupportedLockfileError,
    extract_packages,
    is_supported_lockfile,
    parse_gradle_script,
)
from py_osv_scanner.scanner import (
    DEFAULT_EXCLUDED_DIRS,
    OfflineScanError,
    discover_lockfiles,
    filter_covered_manifests,
    has_covering_lockfile,
    scan_directory,
    scan_lockfiles,
)

__version__ = "0.4.0"

__all__ = [
    "CSPROJ_PATTERN",
    "DEFAULT_EXCLUDED_DIRS",
    "DEFAULT_OSV_API_URL",
    "GO_MANIFEST_NAME",
    "GRADLE_CATALOG_PATTERN",
    "GRADLE_LOCKFILE_NAMES",
    "GRADLE_SCRIPT_NAMES",
    "LOCKFILE_NAMES",
    "REQUIREMENTS_PATTERN",
    "AdvisoryGroup",
    "ExtractedPackage",
    "OfflineOsvStore",
    "OfflineScanError",
    "OsvClient",
    "OsvClientError",
    "PackageResult",
    "ScanResult",
    "SourceResult",
    "UnsupportedLockfileError",
    "VulnerabilitySource",
    "__version__",
    "build_advisory_groups",
    "build_purl",
    "cvss2_base_score",
    "cvss3_base_score",
    "cvss4_base_score",
    "cvss_score_to_severity",
    "cvss_vector_base_score",
    "discover_lockfiles",
    "extract_packages",
    "filter_covered_manifests",
    "fixed_versions_for_package",
    "group_severity",
    "has_covering_lockfile",
    "is_supported_lockfile",
    "parse_gradle_script",
    "primary_advisory_id",
    "resolve_api_base_url",
    "scan_directory",
    "scan_lockfiles",
    "to_osv_scanner_json",
    "union_by_alias",
    "validate_api_base_url",
]
