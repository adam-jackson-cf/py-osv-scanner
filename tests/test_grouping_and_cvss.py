"""Unit tests for CVSS calculation, advisory alias grouping, and JSON output schema."""

from __future__ import annotations

import pytest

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
from py_osv_scanner.models import ExtractedPackage, PackageResult, ScanResult, SourceResult


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
        ("invalid-vector", None),
        ("CVSS:3.1/AV:N/AC:L", None),
    ],
)
def test_cvss3_base_scores(vector: str, expected: float | None) -> None:
    assert cvss3_base_score(vector) == expected


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5),
        ("CVSS:2.0/AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0),
        ("(AV:N/AC:M/Au:N/C:N/I:P/A:N)", 4.3),
        ("AV:L/AC:H/Au:M/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None),
    ],
)
def test_cvss2_base_scores(vector: str, expected: float | None) -> None:
    assert cvss2_base_score(vector) == expected


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3),
        ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:H", 8.9),
        ("CVSS:4.0/AV:A/AC:L/AT:P/PR:H/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 5.7),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:L/SC:H/SI:H/SA:H/E:P", 6.9),
        ("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:INVALID", None),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/IR:BOGUS", None),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AR:NOPE", None),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:INVALID", None),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:INVALID", None),
        ("CVSS:4.0/AV:N/AC:L", None),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None),
    ],
)
def test_cvss4_base_scores(vector: str, expected: float | None) -> None:
    assert cvss4_base_score(vector) == expected


def test_cvss_score_to_severity_bands() -> None:
    assert cvss_score_to_severity(9.0) == "critical"
    assert cvss_score_to_severity(8.9) == "high"
    assert cvss_score_to_severity(7.0) == "high"
    assert cvss_score_to_severity(4.0) == "medium"
    assert cvss_score_to_severity(0.1) == "low"
    assert cvss_score_to_severity(0.0) == "info"
    assert cvss_vector_base_score("8.6") == 8.6


def test_transitive_alias_union_and_primary_selection() -> None:
    vulns = [
        {"id": "PYSEC-2019-217", "aliases": ["CVE-2019-10906"]},
        {"id": "GHSA-462w-v97r-4m45", "aliases": ["CVE-2019-10906", "PYSEC-2019-217"]},
        {"id": "OSV-EXTRA-1", "aliases": ["GHSA-462w-v97r-4m45"]},
        {"id": "PYSEC-2021-66", "aliases": ["CVE-2020-28493"]},
    ]
    unioned = union_by_alias(vulns)
    assert len(unioned) == 2
    assert len(unioned[0]) == 3
    assert len(unioned[1]) == 1

    assert primary_advisory_id(["PYSEC-2019-217", "GHSA-abc", "CVE-2019-10906"]) == "CVE-2019-10906"
    assert primary_advisory_id(["PYSEC-2019-217", "GHSA-abc"]) == "GHSA-abc"
    assert primary_advisory_id(["RUSTSEC-2024-0001"]) == "RUSTSEC-2024-0001"


def test_build_advisory_groups_and_severity_precedence() -> None:
    vulns = [
        {
            "id": "PYSEC-2019-217",
            "aliases": ["CVE-2019-10906", "GHSA-462w-v97r-4m45"],
            "summary": "sandbox escape",
            "severity": [
                {
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                }
            ],
            "affected": [
                {
                    "package": {"name": "Jinja2", "ecosystem": "PyPI"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}],
                }
            ],
        },
        {
            "id": "GHSA-462w-v97r-4m45",
            "aliases": ["CVE-2019-10906"],
            "database_specific": {"severity": "CRITICAL"},
        },
        {
            "id": "GHSA-db-only",
            "database_specific": {"severity": "MODERATE"},
        },
        {
            "id": "OSV-unscored",
        },
    ]

    groups = build_advisory_groups(vulns, "jinja2", "PyPI")
    assert len(groups) == 3

    cve_group = next(g for g in groups if g.primary_id == "CVE-2019-10906")
    assert cve_group.ids == ("GHSA-462w-v97r-4m45", "PYSEC-2019-217")
    assert cve_group.cvss_score == 7.5
    assert cve_group.max_severity == "7.5"
    assert cve_group.severity == "high"
    assert cve_group.severity_source == "cvss_vector"
    assert cve_group.fixed_versions == ("2.10.1",)

    db_group = next(g for g in groups if g.primary_id == "GHSA-db-only")
    assert db_group.severity == "medium"
    assert db_group.severity_source == "database"
    assert db_group.max_severity == ""

    unscored = next(g for g in groups if g.primary_id == "OSV-unscored")
    assert unscored.severity == "medium"
    assert unscored.severity_source == "unscored"
    assert fixed_versions_for_package(vulns, "jinja2", "PyPI") == ["2.10.1"]
    assert group_severity([], max_severity="9.8") == ("critical", "osv_max_severity", 9.8)


def test_to_osv_scanner_json_schema() -> None:
    clean_pkg = ExtractedPackage(ecosystem="PyPI", name="click", version="8.1.7")
    vuln_pkg = ExtractedPackage(ecosystem="PyPI", name="jinja2", version="2.10")
    vuln = {
        "id": "PYSEC-2019-217",
        "aliases": ["CVE-2019-10906"],
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        ],
    }
    groups = build_advisory_groups([vuln], "jinja2", "PyPI")
    scan = ScanResult(
        results=(
            SourceResult(
                source_path="requirements.txt",
                source_type="lockfile",
                packages=(
                    PackageResult(package=clean_pkg),
                    PackageResult(package=vuln_pkg, vulnerabilities=(vuln,), groups=groups),
                ),
            ),
        )
    )

    default_json = to_osv_scanner_json(scan)
    assert len(default_json["results"]) == 1
    pkgs = default_json["results"][0]["packages"]
    assert len(pkgs) == 1
    assert pkgs[0]["package"]["name"] == "jinja2"
    assert pkgs[0]["groups"] == [
        {
            "ids": ["PYSEC-2019-217"],
            "aliases": ["CVE-2019-10906", "PYSEC-2019-217"],
            "max_severity": "9.8",
        }
    ]

    all_json = to_osv_scanner_json(scan, include_all_packages=True)
    assert len(all_json["results"][0]["packages"]) == 2


def test_fixed_versions_case_insensitive_nuget_and_crates_io() -> None:
    nuget_vulns = [
        {
            "id": "GHSA-nuget-0001",
            "aliases": ["CVE-2024-21907"],
            "affected": [
                {
                    "package": {"name": "newtonsoft.json", "ecosystem": "NuGet"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "13.0.1"}],
                        }
                    ],
                },
                {
                    "package": {"name": "Other.Package", "ecosystem": "NuGet"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "9.9.9"}],
                        }
                    ],
                },
            ],
        }
    ]
    assert fixed_versions_for_package(nuget_vulns, "Newtonsoft.Json", "NuGet") == ["13.0.1"]
    nuget_groups = build_advisory_groups(nuget_vulns, "Newtonsoft.Json", "NuGet")
    assert len(nuget_groups) == 1
    assert nuget_groups[0].fixed_versions == ("13.0.1",)

    crates_vulns = [
        {
            "id": "RUSTSEC-2024-0002",
            "affected": [
                {
                    "package": {"name": "Serde-JSON", "ecosystem": "crates.io"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "0"}, {"fixed": "1.0.115"}],
                        }
                    ],
                },
                {
                    "package": {"name": "other_crate", "ecosystem": "crates.io"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                        }
                    ],
                },
            ],
        }
    ]
    assert fixed_versions_for_package(crates_vulns, "serde_json", "crates.io") == ["1.0.115"]
    crates_groups = build_advisory_groups(crates_vulns, "serde_json", "crates.io")
    assert len(crates_groups) == 1
    assert crates_groups[0].fixed_versions == ("1.0.115",)
    assert fixed_versions_for_package(crates_vulns, "unrelated_crate", "crates.io") == []


def test_fixed_versions_skips_git_ranges_and_cross_ecosystem_entries() -> None:
    vuln = {
        "id": "CVE-2026-9999",
        "affected": [
            {
                "package": {"name": "requests", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "2.0.0"}, {"fixed": "2.31.0"}],
                    },
                    {
                        "type": "GIT",
                        "repo": "https://github.com/psf/requests",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "deadbeef1234567890abcdef1234567890abcdef"},
                        ],
                    },
                ],
            },
            {
                "package": {"name": "requests", "ecosystem": "Debian:12"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "2.28.1+dfsg-1+deb12u1"}],
                    }
                ],
            },
            {
                "package": {"name": "requests", "ecosystem": "npm"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "9.9.9"}],
                    }
                ],
            },
        ],
    }
    assert fixed_versions_for_package([vuln], "requests", "PyPI") == ["2.31.0"]
    assert fixed_versions_for_package([vuln], "requests", "npm") == ["9.9.9"]
    groups = build_advisory_groups([vuln], "requests", "PyPI")
    assert len(groups) == 1
    assert groups[0].fixed_versions == ("2.31.0",)
