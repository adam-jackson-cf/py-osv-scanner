"""Tests for OsvClient (mock HTTP server, batching, retries, caching, HTTPS) and OfflineOsvStore."""

from __future__ import annotations

import json
import threading
import zipfile
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from py_osv_scanner.client import (
    OfflineOsvStore,
    OsvClient,
    OsvClientError,
    resolve_api_base_url,
    validate_api_base_url,
)
from py_osv_scanner.models import ExtractedPackage
from py_osv_scanner.scanner import OfflineScanError, scan_lockfiles
from py_osv_scanner.versions import compare_versions, is_version_affected


class _MockOsvState:
    def __init__(self) -> None:
        self.batch_calls: list[list[dict[str, Any]]] = []
        self.vuln_calls: list[str] = []
        self.fail_next_batch_codes: list[int] = []
        self.redirect_to: str | None = None
        self.vulns_by_pkg: dict[tuple[str, str, str], list[str]] = {}
        self.records: dict[str, dict[str, Any]] = {}


@pytest.fixture
def mock_osv_server() -> Iterator[tuple[str, _MockOsvState]]:
    state = _MockOsvState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

        def do_POST(self) -> None:
            if state.redirect_to:
                self.send_response(302)
                self.send_header("Location", state.redirect_to)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if state.fail_next_batch_codes:
                code = state.fail_next_batch_codes.pop(0)
                self.send_response(code)
                if code == 429:
                    self.send_header("Retry-After", "0")
                self.end_headers()
                self.wfile.write(b"transient error")
                return

            queries = payload.get("queries", [])
            state.batch_calls.append(queries)
            results = []
            for q in queries:
                pkg = q.get("package", {})
                key = (str(pkg.get("ecosystem", "")), str(pkg.get("name", "")), str(q.get("version", "")))
                ids = state.vulns_by_pkg.get(key, [])
                results.append({"vulns": [{"id": vid} for vid in ids]} if ids else {})
            body = json.dumps({"results": results}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if not self.path.startswith("/v1/vulns/"):
                self.send_response(404)
                self.end_headers()
                return
            vid = self.path[len("/v1/vulns/") :]
            state.vuln_calls.append(vid)
            record = state.records.get(vid)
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
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.shutdown()
        server.server_close()


def test_api_url_validation_and_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ENAIBLE_OSV_API_URL", raising=False)
    monkeypatch.delenv("OSV_API_URL", raising=False)
    assert resolve_api_base_url() == "https://api.osv.dev"

    monkeypatch.setenv("OSV_API_URL", "https://osv.internal.corp/")
    assert resolve_api_base_url() == "https://osv.internal.corp"

    monkeypatch.setenv("ENAIBLE_OSV_API_URL", "https://enaible-mirror.corp")
    assert resolve_api_base_url() == "https://enaible-mirror.corp"

    assert validate_api_base_url("https://osv.internal.corp/") == "https://osv.internal.corp"
    assert validate_api_base_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"

    with pytest.raises(ValueError, match="HTTPS is required"):
        validate_api_base_url("http://osv.internal.corp")


def test_osv_client_batching_dedup_retries_and_cache(
    mock_osv_server: tuple[str, _MockOsvState],
    tmp_path: Path,
) -> None:
    base_url, state = mock_osv_server
    state.vulns_by_pkg[("npm", "pkg-0", "1.0.0")] = ["GHSA-shared", "GHSA-only-0"]
    state.vulns_by_pkg[("npm", "pkg-1500", "1.0.0")] = ["GHSA-shared"]
    state.records["GHSA-shared"] = {"id": "GHSA-shared", "summary": "Shared advisory"}
    state.records["GHSA-only-0"] = {"id": "GHSA-only-0", "summary": "Specific advisory"}
    state.fail_next_batch_codes = [429, 503]

    packages = [
        ExtractedPackage(ecosystem="npm", name=f"pkg-{i}", version="1.0.0")
        for i in range(2100)
    ]
    # Also include empty-version package that should be skipped from network query
    packages.append(ExtractedPackage(ecosystem="npm", name="no-ver", version=""))

    cache_dir = tmp_path / "osv-cache"
    client = OsvClient(
        api_base_url=base_url,
        batch_size=1000,
        max_retries=3,
        cache_dir=cache_dir,
        sleep_fn=lambda _s: None,
    )
    first = client.query_packages(packages)

    # 2100 packages -> 3 chunks (1000, 1000, 100)
    assert [len(c) for c in state.batch_calls] == [1000, 1000, 100]
    # Shared advisory hydrated only ONCE across both packages
    assert sorted(state.vuln_calls) == ["GHSA-only-0", "GHSA-shared"]
    assert len(first[("npm", "pkg-0", "1.0.0")]) == 2
    assert len(first[("npm", "pkg-1500", "1.0.0")]) == 1

    # Second query should serve hydrated vulns from on-disk cache (0 new GET calls)
    state.vuln_calls.clear()
    second = client.query_packages(
        [ExtractedPackage(ecosystem="npm", name="pkg-0", version="1.0.0")]
    )
    assert state.vuln_calls == []
    assert len(second[("npm", "pkg-0", "1.0.0")]) == 2


def test_osv_client_blocks_cross_host_redirect(
    mock_osv_server: tuple[str, _MockOsvState],
) -> None:
    base_url, state = mock_osv_server
    state.redirect_to = "https://evil.example.com/v1/querybatch"
    client = OsvClient(api_base_url=base_url, max_retries=0)
    with pytest.raises(OsvClientError, match="Blocked cross-host redirect"):
        client.query_packages([ExtractedPackage(ecosystem="PyPI", name="requests", version="2.31.0")])


def test_version_comparison_ecosystems() -> None:
    # PEP 440
    assert compare_versions("1.0.0.dev1", "1.0.0a1", "PyPI") < 0
    assert compare_versions("1.0.0a1", "1.0.0b1", "PyPI") < 0
    assert compare_versions("1.0.0rc1", "1.0.0", "PyPI") < 0
    assert compare_versions("1.0.0", "1.0.0.post1", "PyPI") < 0
    assert compare_versions("1.0.0", "1!0.1.0", "PyPI") < 0

    # SemVer
    assert compare_versions("1.0.0-alpha.1", "1.0.0-alpha.beta", "npm") < 0
    assert compare_versions("1.0.0-beta.2", "1.0.0-beta.11", "npm") < 0
    assert compare_versions("1.0.0-rc.1", "1.0.0", "npm") < 0
    assert compare_versions("v1.2.3", "1.2.3", "Go") == 0

    # Maven
    assert compare_versions("2.0.0-SNAPSHOT", "2.0.0", "Maven") < 0
    assert compare_versions("2.0.0", "2.0.0-sp1", "Maven") < 0

    # Range checks with multiple intervals and last_affected
    affected = {
        "ranges": [
            {
                "type": "ECOSYSTEM",
                "events": [
                    {"introduced": "1.0.0"},
                    {"fixed": "1.5.0"},
                    {"introduced": "2.0.0"},
                    {"last_affected": "2.1.0"},
                ],
            }
        ]
    }
    assert not is_version_affected("0.9.9", affected, "PyPI")
    assert is_version_affected("1.2.0", affected, "PyPI")
    assert not is_version_affected("1.5.0", affected, "PyPI")
    assert is_version_affected("2.1.0", affected, "PyPI")
    assert not is_version_affected("2.1.1", affected, "PyPI")


def test_offline_osv_store_zip_and_scan(tmp_path: Path) -> None:
    db_root = tmp_path / "offline-db"
    pypi_dir = db_root / "PyPI"
    pypi_dir.mkdir(parents=True)

    advisory_vuln = {
        "id": "PYSEC-2023-74",
        "aliases": ["CVE-2023-32681", "GHSA-j8r2-6x86-q33q"],
        "summary": "Unintended leak of Proxy-Authorization header in requests",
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
    advisory_withdrawn = {
        "id": "PYSEC-WITHDRAWN",
        "withdrawn": "2024-01-01T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
            }
        ],
    }
    with zipfile.ZipFile(pypi_dir / "all.zip", "w") as zf:
        zf.writestr("PYSEC-2023-74.json", json.dumps(advisory_vuln))
        zf.writestr("PYSEC-WITHDRAWN.json", json.dumps(advisory_withdrawn))

    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.30.0\nclick==8.1.7\n", encoding="utf-8")

    # Offline without DB raises clear error
    with pytest.raises(OfflineScanError):
        scan_lockfiles([req], offline=True)

    # Offline with DB finds PYSEC-2023-74 and skips withdrawn advisory
    result = scan_lockfiles([req], offline=True, offline_db_path=db_root)
    assert len(result.results) == 1
    vuln_pkgs = [p for p in result.results[0].packages if p.vulnerabilities]
    assert len(vuln_pkgs) == 1
    assert vuln_pkgs[0].package.name == "requests"
    assert len(vuln_pkgs[0].groups) == 1
    assert vuln_pkgs[0].groups[0].primary_id == "CVE-2023-32681"
    assert vuln_pkgs[0].groups[0].fixed_versions == ("2.31.0",)

    # Direct store check for fixed version returns empty
    store = OfflineOsvStore(db_root)
    fixed_res = store.query_packages(
        [ExtractedPackage(ecosystem="PyPI", name="requests", version="2.31.0")]
    )
    assert fixed_res == {}
