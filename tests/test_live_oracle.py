"""Opt-in live api.osv.dev differential parity against real osv-scanner 2.7.0.

Run explicitly via:
    uv run pytest -v -m live_oracle tests/test_live_oracle.py
or:
    ./checks/run.sh --tier ci --live-oracle
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import py_osv_scanner
from tests.oracle import oracle_scan_live


def _group_fingerprints(
    payload: dict[str, Any],
) -> dict[tuple[str, str, str], dict[frozenset[str], str]]:
    """Normalize OSV JSON results into {(ecosystem, name, version): {frozenset(ids): max_severity}}."""
    out: dict[tuple[str, str, str], dict[frozenset[str], str]] = {}
    for result in payload.get("results", []) or []:
        for pkg_entry in result.get("packages", []) or []:
            pkg = pkg_entry.get("package", {}) or {}
            key = (str(pkg.get("ecosystem", "")), str(pkg.get("name", "")), str(pkg.get("version", "")))
            groups = pkg_entry.get("groups", []) or []
            if not groups:
                continue
            bucket = out.setdefault(key, {})
            for group in groups:
                ids = frozenset(str(i) for i in group.get("ids", []) if i)
                if ids:
                    bucket[ids] = str(group.get("max_severity") or "")
    return out


@pytest.mark.live_oracle
def test_live_api_osv_dev_parity_against_real_osv_scanner(
    tmp_path: Path,
    require_oracle: str,
) -> None:
    _ = require_oracle
    req_file = tmp_path / "requirements.txt"
    # urllib3==1.24.1 includes live CVSS v4.0 advisories (e.g. GHSA-2xpw-w6gg-jr37)
    req_file.write_text("requests==2.30.0\nurllib3==1.24.1\n", encoding="utf-8")

    pkg_lock = tmp_path / "package-lock.json"
    pkg_lock.write_text(
        json.dumps(
            {
                "name": "live-fixture",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "live-fixture", "version": "1.0.0"},
                    "node_modules/lodash": {
                        "version": "4.17.20",
                        "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
                        "integrity": "sha512-PlhdFcillOINfeV7Ni6oF1TAEayyZBoZ8bcshTHqOYJYlrqzRK5hagpagky5o4HfCzzd1TRkXPMFq6cKk9rGmA==",
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    go_mod = tmp_path / "go.mod"
    go_mod.write_text(
        "module example.com/livefixture\n\ngo 1.21.0\n\nrequire golang.org/x/net v0.17.0\n",
        encoding="utf-8",
    )

    cargo_lock = tmp_path / "Cargo.lock"
    cargo_lock.write_text(
        'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.197"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
        encoding="utf-8",
    )

    # Query live api.osv.dev with both real osv-scanner 2.7.0 (with ScanGoModVersion=true) and py-osv-scanner
    osv_cfg = tmp_path / "osv-scanner.toml"
    osv_cfg.write_text("ScanGoModVersion = true\n", encoding="utf-8")
    oracle_payload = oracle_scan_live(tmp_path, mode="dir", config_path=osv_cfg)
    py_osv_scanner_result = py_osv_scanner.scan_directory(tmp_path)
    py_osv_scanner_payload = py_osv_scanner.to_osv_scanner_json(py_osv_scanner_result)

    expected = _group_fingerprints(oracle_payload)
    actual = _group_fingerprints(py_osv_scanner_payload)

    # Confirm live oracle actually exercised CVSS v4.0 scoring alongside CVSS v3.x
    seen_severity_types = {
        str(sev.get("type") or "")
        for result in py_osv_scanner_payload.get("results", []) or []
        for pkg_entry in result.get("packages", []) or []
        for vuln in pkg_entry.get("vulnerabilities", []) or []
        for sev in vuln.get("severity", []) or []
        if isinstance(sev, dict)
    }
    assert "CVSS_V4" in seen_severity_types, (
        f"Expected at least one live CVSS_V4 advisory, saw {sorted(seen_severity_types)}"
    )
    assert "CVSS_V3" in seen_severity_types, (
        f"Expected at least one live CVSS_V3 advisory, saw {sorted(seen_severity_types)}"
    )

    assert expected, "Expected known historical vulnerabilities from live api.osv.dev"
    assert set(actual.keys()) == set(expected.keys()), (
        f"Vulnerable package set mismatch:\n  expected={sorted(expected)}\n  actual={sorted(actual)}"
    )
    for pkg_key, expected_groups in expected.items():
        actual_groups = actual[pkg_key]
        missing = set(expected_groups) - set(actual_groups)
        spurious = set(actual_groups) - set(expected_groups)
        assert not missing and not spurious, (
            f"Advisory group mismatch for {pkg_key}:\n  missing={missing}\n  spurious={spurious}"
        )
        for group_ids, expected_sev in expected_groups.items():
            assert actual_groups[group_ids] == expected_sev, (
                f"max_severity mismatch for {pkg_key} {sorted(group_ids)}: "
                f"expected={expected_sev!r}, actual={actual_groups[group_ids]!r}"
            )
