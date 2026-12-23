"""Differential parity oracle wrapper around the real osv-scanner binary."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

DEFAULT_ORACLE_PATH = "/Users/adamjackson/.local/share/mise/shims/osv-scanner"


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


def oracle_extract_tuples(
    target: Path,
    *,
    mode: str = "lockfile",
    lockfile_spec: str | None = None,
) -> set[tuple[str, str, str]]:
    """Run real osv-scanner offline and return extracted (ecosystem, name, version) tuples."""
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
    if mode == "lockfile":
        cmd.extend(["--lockfile", lockfile_spec or str(target)])
    else:
        cmd.append(str(target))

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if not proc.stdout.strip():
        raise RuntimeError(
            f"osv-scanner returned empty stdout (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    payload: dict[str, Any] = json.loads(proc.stdout)
    tuples: set[tuple[str, str, str]] = set()
    for result in payload.get("results", []) or []:
        for pkg_entry in result.get("packages", []) or []:
            pkg = pkg_entry.get("package", {}) or {}
            eco = str(pkg.get("ecosystem") or "")
            name = str(pkg.get("name") or "")
            ver = str(pkg.get("version") or "")
            if eco and name:
                tuples.add((eco, name, ver))
    return tuples


def oracle_scan_live(
    target: Path,
    *,
    mode: str = "lockfile",
    lockfile_spec: str | None = None,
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
    if mode == "lockfile":
        cmd.extend(["--lockfile", lockfile_spec or str(target)])
    else:
        cmd.append(str(target))

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise RuntimeError(
            f"osv-scanner live scan failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    data: dict[str, Any] = json.loads(proc.stdout)
    return data
