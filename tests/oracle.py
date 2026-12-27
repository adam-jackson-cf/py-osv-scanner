"""Differential parity oracle wrapper around the real osv-scanner binary."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

DEFAULT_ORACLE_PATH = "/Users/adamjackson/.local/share/mise/shims/osv-scanner"
_DEV_DEPENDENCY_GROUPS = frozenset({"dev", "test"})


def find_osv_scanner() -> str | None:
    """Locate the real osv-scanner binary for differential parity verification."""
    env_bin = os.environ.get("OSV_SCANNER_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    found = shutil.which("osv-scanner")
    if found:
        return found
    if Path(DEFAULT_ORACLE_PATH).is_file():
        return DEFAULT_ORACLE_PATH
    return None


def oracle_extract_records(
    target: Path,
    *,
    mode: str = "lockfile",
    lockfile_spec: str | None = None,
    plugins: Sequence[str] | None = None,
    config_path: Path | None = None,
) -> set[tuple[str, str, str, bool]]:
    """Run real osv-scanner offline and return (ecosystem, name, version, is_dev) tuples."""
    binary = find_osv_scanner()
    if binary is None:
        raise RuntimeError("osv-scanner binary not found for differential parity oracle")

    cmd = [
        binary,
        "scan",
        "source",
        "--offline",
        "--no-resolve",
        "--all-packages",
        "--format",
        "json",
        "--verbosity",
        "error",
    ]
    if config_path is not None:
        cmd.extend(["--config", str(config_path)])
    if plugins:
        for plugin in plugins:
            cmd.extend(["--x-plugins", plugin])
    if mode == "lockfile":
        cmd.extend(["--lockfile", lockfile_spec or str(target)])
    else:
        cmd.extend(["-r", str(target)])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if not proc.stdout.strip():
        raise RuntimeError(
            f"osv-scanner returned empty stdout (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    payload: dict[str, Any] = json.loads(proc.stdout)
    records: set[tuple[str, str, str, bool]] = set()
    for result in payload.get("results", []) or []:
        for pkg_entry in result.get("packages", []) or []:
            pkg = pkg_entry.get("package", {}) or {}
            eco = str(pkg.get("ecosystem") or "")
            name = str(pkg.get("name") or "")
            ver = str(pkg.get("version") or "")
            dep_groups = pkg_entry.get("dependency_groups") or []
            is_dev = isinstance(dep_groups, list) and any(
                str(g).lower() in _DEV_DEPENDENCY_GROUPS for g in dep_groups
            )
            if eco and name:
                records.add((eco, name, ver, is_dev))
    return records


def oracle_extract_tuples(
    target: Path,
    *,
    mode: str = "lockfile",
    lockfile_spec: str | None = None,
    plugins: Sequence[str] | None = None,
    config_path: Path | None = None,
) -> set[tuple[str, str, str]]:
    """Run real osv-scanner offline and return extracted (ecosystem, name, version) tuples."""
    return {
        (eco, name, ver)
        for eco, name, ver, _is_dev in oracle_extract_records(
            target,
            mode=mode,
            lockfile_spec=lockfile_spec,
            plugins=plugins,
            config_path=config_path,
        )
    }


def oracle_scan_live(
    target: Path,
    *,
    mode: str = "lockfile",
    lockfile_spec: str | None = None,
    config_path: Path | None = None,
) -> dict[str, Any]:
    """Run real osv-scanner live against api.osv.dev and return parsed JSON."""
    binary = find_osv_scanner()
    if binary is None:
        raise RuntimeError("osv-scanner binary not found for live oracle")

    cmd = [
        binary,
        "scan",
        "source",
        "--no-resolve",
        "--no-call-analysis=all",
        "--format",
        "json",
        "--verbosity",
        "error",
    ]
    if config_path is not None:
        cmd.extend(["--config", str(config_path)])
    if mode == "lockfile":
        cmd.extend(["--lockfile", lockfile_spec or str(target)])
    else:
        cmd.extend(["-r", str(target)])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise RuntimeError(
            f"osv-scanner live scan failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    data: dict[str, Any] = json.loads(proc.stdout)
    return data
