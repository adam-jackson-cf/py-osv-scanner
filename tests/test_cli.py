"""Tests for the py-osv-scanner CLI."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from py_osv_scanner import __version__
from py_osv_scanner.cli import main


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert f"py-osv-scanner {__version__}" in captured.out


def test_cli_extract_json_and_table(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.31.0\nclick==8.1.7\n", encoding="utf-8")

    rc = main(["extract", "--format", "json", str(req)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert [(p["ecosystem"], p["name"], p["version"]) for p in payload] == [
        ("PyPI", "requests", "2.31.0"),
        ("PyPI", "click", "8.1.7"),
    ]

    rc_table = main(["extract", "--format", "table", str(req)])
    assert rc_table == 0
    out = capsys.readouterr().out
    assert "requests" in out
    assert "2.31.0" in out


def test_cli_scan_offline_db_exit_codes_and_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_root = tmp_path / "db"
    (db_root / "PyPI").mkdir(parents=True)
    advisory = {
        "id": "PYSEC-2023-74",
        "aliases": ["CVE-2023-32681"],
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N"}
        ],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}],
                    }
                ],
            }
        ],
    }
    with zipfile.ZipFile(db_root / "PyPI" / "all.zip", "w") as zf:
        zf.writestr("PYSEC-2023-74.json", json.dumps(advisory))

    proj_vuln = tmp_path / "vuln"
    proj_vuln.mkdir()
    (proj_vuln / "requirements.txt").write_text("requests==2.30.0\n", encoding="utf-8")

    # Vulnerable scan returns exit code 1 with valid osv-scanner JSON
    rc_vuln = main(
        ["scan", "--offline", "--offline-db", str(db_root), "--format", "json", str(proj_vuln)]
    )
    assert rc_vuln == 1
    data = json.loads(capsys.readouterr().out)
    assert len(data["results"]) == 1
    assert data["results"][0]["packages"][0]["package"]["name"] == "requests"

    # Table output also returns 1
    rc_table = main(
        ["scan", "--offline", "--offline-db", str(db_root), "--format", "table", str(proj_vuln)]
    )
    assert rc_table == 1
    table_out = capsys.readouterr().out
    assert "CVE-2023-32681" in table_out
    assert "2.31.0" in table_out

    # Clean scan returns exit code 0
    proj_clean = tmp_path / "clean"
    proj_clean.mkdir()
    (proj_clean / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    rc_clean = main(
        ["scan", "--offline", "--offline-db", str(db_root), "--format", "json", str(proj_clean)]
    )
    assert rc_clean == 0
    assert json.loads(capsys.readouterr().out) == {"results": []}

    # Offline without DB returns exit code 2
    rc_err = main(["scan", "--offline", str(proj_vuln)])
    assert rc_err == 2
    assert "error:" in capsys.readouterr().err


def test_cli_extract_and_scan_go_mod_version_flag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    go_mod = tmp_path / "go.mod"
    go_mod.write_text(
        "module example.com/app\n\ngo 1.23\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
        encoding="utf-8",
    )

    # Default omits stdlib
    rc_default = main(["extract", "--format", "json", str(go_mod)])
    assert rc_default == 0
    assert [
        (p["ecosystem"], p["name"], p["version"]) for p in json.loads(capsys.readouterr().out)
    ] == [("Go", "github.com/gin-gonic/gin", "1.9.1")]

    # --scan-go-mod-version emits normalized stdlib (1.23 -> 1.23.99)
    rc_optin = main(["extract", "--format", "json", "--scan-go-mod-version", str(go_mod)])
    assert rc_optin == 0
    assert [
        (p["ecosystem"], p["name"], p["version"]) for p in json.loads(capsys.readouterr().out)
    ] == [
        ("Go", "github.com/gin-gonic/gin", "1.9.1"),
        ("Go", "stdlib", "1.23.99"),
    ]

    # scan_directory also respects scan_go_mod_version with offline DB
    db_root = tmp_path / "go-db"
    (db_root / "Go").mkdir(parents=True)
    advisory = {
        "id": "GO-2025-9999",
        "affected": [
            {
                "package": {"ecosystem": "Go", "name": "stdlib"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "1.24.0"}],
                    }
                ],
            }
        ],
    }
    (db_root / "Go" / "GO-2025-9999.json").write_text(json.dumps(advisory), encoding="utf-8")

    rc_scan_default = main(
        ["scan", "--offline", "--offline-db", str(db_root), "--format", "json", str(tmp_path)]
    )
    assert rc_scan_default == 0
    assert json.loads(capsys.readouterr().out) == {"results": []}

    rc_scan_optin = main(
        [
            "scan",
            "--offline",
            "--offline-db",
            str(db_root),
            "--format",
            "json",
            "--scan-go-mod-version",
            str(tmp_path),
        ]
    )
    assert rc_scan_optin == 1
    scan_payload = json.loads(capsys.readouterr().out)
    assert [
        (p["package"]["name"], p["package"]["version"])
        for r in scan_payload["results"]
        for p in r["packages"]
    ] == [("stdlib", "1.23.99")]
