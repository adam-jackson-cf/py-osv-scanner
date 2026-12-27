"""Layer B: Deterministic end-to-end advisory, grouping, severity, and JSON parity."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

import py_osv_scanner

MOCK_RECORDS: dict[str, dict[str, Any]] = {
    "PYSEC-2019-217": {
        "id": "PYSEC-2019-217",
        "aliases": ["CVE-2019-10906", "GHSA-462w-v97r-4m45"],
        "summary": "Jinja2 sandbox escape via str.format_map",
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"}
        ],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "jinja2"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}
                ],
            }
        ],
    },
    "GHSA-462w-v97r-4m45": {
        "id": "GHSA-462w-v97r-4m45",
        "aliases": ["CVE-2019-10906"],
        "summary": "Jinja2 sandbox escape",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "jinja2"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}
                ],
            }
        ],
    },
    "GHSA-35jh-r3h4-6jhm": {
        "id": "GHSA-35jh-r3h4-6jhm",
        "aliases": ["CVE-2021-23337"],
        "summary": "Command Injection in lodash",
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}
        ],
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}
                ],
            }
        ],
    },
    "GO-2023-2102": {
        "id": "GO-2023-2102",
        "aliases": ["CVE-2023-39325", "GHSA-4374-p667-p6c8"],
        "summary": "HTTP/2 rapid reset DoS in golang.org/x/net",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.17.0"}]}
                ],
            }
        ],
    },
    "GHSA-unfixed-0001": {
        "id": "GHSA-unfixed-0001",
        "summary": "Advisory with no fixed version yet",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
            }
        ],
    },
    "GHSA-2xpw-w6gg-jr37": {
        "id": "GHSA-2xpw-w6gg-jr37",
        "aliases": ["CVE-2026-0001"],
        "summary": "CVSS v4.0 scored advisory",
        "severity": [
            {
                "type": "CVSS_V4",
                "score": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:H",
            }
        ],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "urllib3"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.2.2"}]}
                ],
            }
        ],
    },
    "CVE-2013-0001": {
        "id": "CVE-2013-0001",
        "summary": "Legacy CVSS v2.0-only scored advisory",
        "severity": [
            {
                "type": "CVSS_V2",
                "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
            }
        ],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "legacy-lib"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}
                ],
            }
        ],
    },
}

MOCK_QUERY_MAP: dict[tuple[str, str, str], list[str]] = {
    ("PyPI", "jinja2", "2.10"): ["PYSEC-2019-217", "GHSA-462w-v97r-4m45"],
    ("PyPI", "urllib3", "1.24.1"): ["GHSA-2xpw-w6gg-jr37"],
    ("PyPI", "legacy-lib", "1.0.0"): ["CVE-2013-0001"],
    ("npm", "lodash", "4.17.20"): ["GHSA-35jh-r3h4-6jhm", "GHSA-unfixed-0001"],
    ("Go", "golang.org/x/net", "0.16.0"): ["GO-2023-2102"],
}


@pytest.fixture
def realistic_mock_osv() -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            results = []
            for q in payload.get("queries", []):
                pkg = q.get("package", {})
                key = (str(pkg.get("ecosystem", "")), str(pkg.get("name", "")), str(q.get("version", "")))
                ids = MOCK_QUERY_MAP.get(key, [])
                results.append({"vulns": [{"id": vid} for vid in ids]} if ids else {})
            body = json.dumps({"results": results}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            vid = self.path[len("/v1/vulns/") :]
            record = MOCK_RECORDS.get(vid)
            if record is None:
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps(record).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def test_e2e_multi_ecosystem_scan_and_osv_json_parity(
    tmp_path: Path,
    realistic_mock_osv: str,
) -> None:
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\nclick==8.1.7\n", encoding="utf-8")
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "web",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "web"},
                    "node_modules/lodash": {"version": "4.17.20"},
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "service").mkdir()
    (tmp_path / "service" / "go.mod").write_text(
        "module example.com/svc\n\ngo 1.22\n\nrequire golang.org/x/net v0.16.0\n",
        encoding="utf-8",
    )
    (tmp_path / "service" / "go.sum").write_text("", encoding="utf-8")
    # Excluded directory should be ignored
    (tmp_path / "node_modules" / "ignored").mkdir(parents=True)
    (tmp_path / "node_modules" / "ignored" / "package-lock.json").write_text("{}", encoding="utf-8")

    scan_result = py_osv_scanner.scan_directory(tmp_path, api_base_url=realistic_mock_osv)
    report = py_osv_scanner.to_osv_scanner_json(scan_result)

    assert len(report["results"]) == 3
    by_source = {r["source"]["path"]: r for r in report["results"]}
    assert set(by_source) == {"requirements.txt", "web/package-lock.json", "service/go.mod"}

    # PyPI: jinja2 aliases merged into 1 group with CVSS 8.6 and fixed version 2.10.1
    py_pkg = by_source["requirements.txt"]["packages"][0]
    assert py_pkg["package"]["name"] == "jinja2"
    assert len(py_pkg["groups"]) == 1
    assert py_pkg["groups"][0] == {
        "ids": ["GHSA-462w-v97r-4m45", "PYSEC-2019-217"],
        "aliases": ["CVE-2019-10906", "GHSA-462w-v97r-4m45", "PYSEC-2019-217"],
        "max_severity": "8.6",
    }

    # npm: lodash has 2 distinct groups (CVE-2021-23337 fixed in 4.17.21 + unfixed GHSA)
    npm_pkg = by_source["web/package-lock.json"]["packages"][0]
    assert len(npm_pkg["groups"]) == 2
    assert npm_pkg["groups"][0]["max_severity"] == "7.2"
    assert npm_pkg["groups"][1]["max_severity"] == ""

    # Go: golang.org/x/net has 1 group (database_specific HIGH, no CVSS vector -> max_severity="")
    go_pkg = by_source["service/go.mod"]["packages"][0]
    assert go_pkg["package"]["ecosystem"] == "Go"
    assert go_pkg["package"]["version"] == "0.16.0"
    assert len(go_pkg["groups"]) == 1
    assert "CVE-2023-39325" in go_pkg["groups"][0]["aliases"]

    # Also verify structured ScanResult exposes fixed_versions and canonical severities directly
    py_source = next(s for s in scan_result.results if s.source_path == "requirements.txt")
    jinja_res = next(p for p in py_source.packages if p.package.name == "jinja2")
    assert jinja_res.groups[0].severity == "high"
    assert jinja_res.groups[0].fixed_versions == ("2.10.1",)


def test_e2e_cvss4_and_cvss2_max_severity_parity(
    tmp_path: Path,
    realistic_mock_osv: str,
) -> None:
    (tmp_path / "requirements.txt").write_text(
        "urllib3==1.24.1\nlegacy-lib==1.0.0\n",
        encoding="utf-8",
    )

    scan_result = py_osv_scanner.scan_directory(tmp_path, api_base_url=realistic_mock_osv)
    report = py_osv_scanner.to_osv_scanner_json(scan_result)

    assert len(report["results"]) == 1
    by_pkg = {
        entry["package"]["name"]: entry
        for entry in report["results"][0]["packages"]
    }
    assert by_pkg["urllib3"]["groups"] == [
        {
            "ids": ["GHSA-2xpw-w6gg-jr37"],
            "aliases": ["CVE-2026-0001", "GHSA-2xpw-w6gg-jr37"],
            "max_severity": "8.9",
        }
    ]
    assert by_pkg["legacy-lib"]["groups"] == [
        {
            "ids": ["CVE-2013-0001"],
            "aliases": ["CVE-2013-0001"],
            "max_severity": "7.5",
        }
    ]

    # Verify structured AdvisoryGroup fields match
    pkg_results = {p.package.name: p for p in scan_result.results[0].packages}
    assert pkg_results["urllib3"].groups[0].cvss_score == 8.9
    assert pkg_results["urllib3"].groups[0].severity == "high"
    assert pkg_results["legacy-lib"].groups[0].cvss_score == 7.5
    assert pkg_results["legacy-lib"].groups[0].severity == "high"
