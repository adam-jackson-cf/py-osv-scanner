"""Advisory alias grouping, severity resolution, and osv-scanner JSON formatting."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from py_osv_scanner.cvss import (
    cvss_score_to_severity,
    parse_numeric_score,
    score_from_severity_entry,
)
from py_osv_scanner.models import AdvisoryGroup, ScanResult
from py_osv_scanner.parsers.python import normalize_pypi_name

_DATABASE_SEVERITY: dict[str, str] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}
_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}
_UNSCORED_SEVERITY = "medium"


def union_by_alias(vulnerabilities: Sequence[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group advisories whose IDs or aliases overlap transitively."""
    groups: list[tuple[set[str], list[dict[str, Any]]]] = []
    for vuln in vulnerabilities:
        vid = str(vuln.get("id") or "")
        identifiers = {vid} if vid else set()
        raw_aliases = vuln.get("aliases") or []
        if isinstance(raw_aliases, list):
            identifiers.update(str(alias) for alias in raw_aliases if alias)
        overlapping = [group for group in groups if group[0] & identifiers]
        merged_ids = set(identifiers)
        merged_members = [vuln]
        for group in overlapping:
            merged_ids |= group[0]
            merged_members = [*group[1], *merged_members]
            groups.remove(group)
        groups.append((merged_ids, merged_members))
    return [members for _ids, members in groups]


def primary_advisory_id(identifiers: Sequence[str]) -> str:
    """Prefer CVE, then GHSA, then the first sorted identifier."""
    ordered = sorted(set(identifiers))
    for prefix in ("CVE-", "GHSA-"):
        for identifier in ordered:
            if identifier.startswith(prefix):
                return identifier
    return ordered[0] if ordered else "OSV"


def _package_name_matches(
    affected_name: str | None, package_name: str, ecosystem: str | None
) -> bool:
    if affected_name is None:
        return True
    if affected_name == package_name:
        return True
    eco_low = (ecosystem or "").strip().lower()
    if eco_low == "pypi":
        return normalize_pypi_name(affected_name) == normalize_pypi_name(package_name)
    if eco_low == "nuget":
        return affected_name.strip().lower() == package_name.strip().lower()
    if eco_low == "crates.io":
        return (
            affected_name.strip().lower().replace("_", "-")
            == package_name.strip().lower().replace("_", "-")
        )
    return False


def fixed_versions_for_package(
    members: Sequence[dict[str, Any]],
    package_name: str,
    ecosystem: str | None = None,
) -> list[str]:
    """Extract sorted unique fixed versions from OSV affected[].ranges[].events."""
    fixed: set[str] = set()
    target_eco = ecosystem.strip().lower() if ecosystem is not None else None
    for member in members:
        for affected in member.get("affected", []) or []:
            if not isinstance(affected, dict):
                continue
            affected_pkg = affected.get("package") or {}
            if not isinstance(affected_pkg, dict):
                affected_pkg = {}
            aff_eco = affected_pkg.get("ecosystem")
            if (
                target_eco
                and aff_eco is not None
                and str(aff_eco).strip()
                and str(aff_eco).strip().lower() != target_eco
            ):
                continue
            aff_name = affected_pkg.get("name")
            if not _package_name_matches(
                str(aff_name) if aff_name is not None else None, package_name, ecosystem
            ):
                continue
            for version_range in affected.get("ranges", []) or []:
                if not isinstance(version_range, dict):
                    continue
                if str(version_range.get("type") or "").strip().upper() == "GIT":
                    continue
                for event in version_range.get("events", []) or []:
                    if isinstance(event, dict) and event.get("fixed"):
                        fixed.add(str(event["fixed"]))
    return sorted(fixed)


def group_severity(
    members: Sequence[dict[str, Any]],
    max_severity: str | None = None,
) -> tuple[str, str, float | None]:
    """Resolve (canonical_severity, severity_source, cvss_score) for a group."""
    explicit_score = parse_numeric_score(max_severity)
    if explicit_score is not None:
        return cvss_score_to_severity(explicit_score), "osv_max_severity", explicit_score

    vector_scores = [
        score
        for score in (
            score_from_severity_entry(entry)
            for member in members
            for entry in (member.get("severity") or [])
            if isinstance(entry, dict)
        )
        if score is not None
    ]
    if vector_scores:
        best = max(vector_scores)
        return cvss_score_to_severity(best), "cvss_vector", best

    db_levels: list[str] = []
    for member in members:
        db_spec = member.get("database_specific")
        if isinstance(db_spec, dict):
            label = str(db_spec.get("severity") or "").upper()
            if label in _DATABASE_SEVERITY:
                db_levels.append(_DATABASE_SEVERITY[label])
    if db_levels:
        return min(db_levels, key=_SEVERITY_RANK.__getitem__), "database", None

    return _UNSCORED_SEVERITY, "unscored", None


def build_advisory_groups(
    vulnerabilities: Sequence[dict[str, Any]],
    package_name: str,
    ecosystem: str | None = None,
) -> tuple[AdvisoryGroup, ...]:
    """Group aliased OSV vulnerabilities and compute CVSS severity + fixed versions."""
    groups: list[AdvisoryGroup] = []
    for members in union_by_alias(vulnerabilities):
        ids = tuple(sorted({str(m.get("id") or "OSV") for m in members}))
        alias_set: set[str] = set(ids)
        for member in members:
            raw_aliases = member.get("aliases") or []
            if isinstance(raw_aliases, list):
                alias_set.update(str(a) for a in raw_aliases if a)
        aliases = tuple(sorted(alias_set))
        primary = primary_advisory_id(aliases)
        severity, severity_source, score = group_severity(members)
        max_sev_str = f"{score:.1f}" if score is not None else ""
        fixed = tuple(fixed_versions_for_package(members, package_name, ecosystem))
        groups.append(
            AdvisoryGroup(
                ids=ids,
                aliases=aliases,
                primary_id=primary,
                max_severity=max_sev_str,
                cvss_score=score,
                severity=severity,
                severity_source=severity_source,
                fixed_versions=fixed,
                vulnerabilities=tuple(members),
            )
        )
    groups.sort(key=lambda g: (g.primary_id, g.ids))
    return tuple(groups)


def to_osv_scanner_json(
    scan_result: ScanResult,
    *,
    include_all_packages: bool = False,
) -> dict[str, Any]:
    """Format a ScanResult into the exact ``osv-scanner --format json`` schema."""
    results_payload: list[dict[str, Any]] = []
    for source in scan_result.results:
        packages_payload: list[dict[str, Any]] = []
        for pkg_result in source.packages:
            if not include_all_packages and not pkg_result.vulnerabilities:
                continue
            pkg = pkg_result.package
            entry: dict[str, Any] = {
                "package": {
                    "name": pkg.name,
                    "version": pkg.version,
                    "ecosystem": pkg.ecosystem,
                    "purl": pkg.purl,
                }
            }
            if pkg_result.vulnerabilities:
                entry["vulnerabilities"] = list(pkg_result.vulnerabilities)
            if pkg_result.groups:
                entry["groups"] = [
                    {
                        "ids": list(group.ids),
                        "aliases": list(group.aliases),
                        "max_severity": group.max_severity,
                    }
                    for group in pkg_result.groups
                ]
            packages_payload.append(entry)

        if packages_payload:
            results_payload.append(
                {
                    "source": {
                        "path": source.source_path,
                        "type": source.source_type,
                    },
                    "packages": packages_payload,
                }
            )
    return {"results": results_payload}
