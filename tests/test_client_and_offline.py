"""Tests for OsvClient (mock HTTP server, batching, retries, caching, HTTPS) and OfflineOsvStore."""

from __future__ import annotations

import json
import os
import threading
import time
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
    _should_bypass_proxy,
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
    with (
        OsvClient(api_base_url=base_url, max_retries=0) as client,
        pytest.raises(OsvClientError, match="Blocked cross-host redirect"),
    ):
        client.query_packages(
            [ExtractedPackage(ecosystem="PyPI", name="requests", version="2.31.0")]
        )


def test_osv_client_keep_alive_connection_reuse() -> None:
    accepted_sockets = 0
    handled_requests = 0

    class KeepAliveHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

        def do_POST(self) -> None:
            nonlocal handled_requests
            handled_requests += 1
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({"results": [{"vulns": [{"id": "GHSA-ka-1"}]}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            nonlocal handled_requests
            handled_requests += 1
            body = json.dumps({"id": "GHSA-ka-1", "summary": "Keep-alive test"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)

    class CountingServer(ThreadingHTTPServer):
        def get_request(self) -> tuple[Any, Any]:
            nonlocal accepted_sockets
            accepted_sockets += 1
            return super().get_request()

    server = CountingServer(("127.0.0.1", 0), KeepAliveHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with OsvClient(
            api_base_url=f"http://127.0.0.1:{port}",
            max_workers=1,
            max_retries=0,
        ) as client:
            pkg = ExtractedPackage(ecosystem="PyPI", name="requests", version="2.30.0")
            first = client.query_packages([pkg])
            second = client.query_packages([pkg])
            assert first[pkg.identity][0]["id"] == "GHSA-ka-1"
            assert second[pkg.identity][0]["id"] == "GHSA-ka-1"
        # 4 sequential HTTP requests (2 POST + 2 GET) over a single reused TCP connection
        assert handled_requests == 4
        assert accepted_sockets == 1
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("redirect_code", [301, 302])
def test_osv_client_does_not_resend_post_on_301_302_and_blocks_downgrade(
    redirect_code: int,
) -> None:
    seen_methods: list[tuple[str, str, int]] = []

    class RedirectHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            seen_methods.append(("POST", self.path, length))
            if self.path == "/v1/querybatch":
                self.send_response(redirect_code)
                self.send_header("Location", "/v1/redirected")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            seen_methods.append(("GET", self.path, int(self.headers.get("Content-Length", "0"))))
            body = json.dumps({"results": [{}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with OsvClient(api_base_url=f"http://127.0.0.1:{port}", max_retries=0) as client:
            res = client.query_packages(
                [ExtractedPackage(ecosystem="PyPI", name="requests", version="2.31.0")]
            )
            assert res == {}
        assert seen_methods == [
            ("POST", "/v1/querybatch", seen_methods[0][2]),
            ("GET", "/v1/redirected", 0),
        ]
    finally:
        server.shutdown()
        server.server_close()

    # Scheme downgrade (https -> http) must be rejected even on same host
    from py_osv_scanner.client import _validate_redirect_target

    with pytest.raises(OsvClientError, match="Blocked redirect to insecure URL"):
        _validate_redirect_target(
            "http://api.osv.dev/v1/querybatch",
            expected_scheme="https",
            expected_host="api.osv.dev",
        )


def test_osv_client_proxy_and_no_proxy(
    mock_osv_server: tuple[str, _MockOsvState],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_url, state = mock_osv_server
    proxy_hits: list[str] = []

    class ProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

        def do_POST(self) -> None:
            proxy_hits.append(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({"results": [{}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    proxy_server = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    proxy_port = proxy_server.server_address[1]
    proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
    proxy_thread.start()
    try:
        for var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
            monkeypatch.delenv(var, raising=False)

        # Proxy configured without NO_PROXY -> traffic routes through proxy
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{proxy_port}")
        pkg = ExtractedPackage(ecosystem="PyPI", name="requests", version="2.31.0")
        with OsvClient(api_base_url=target_url, max_retries=0) as client:
            assert client.query_packages([pkg]) == {}
        assert len(proxy_hits) == 1
        assert state.batch_calls == []

        # NO_PROXY matching target host -> bypasses proxy and hits direct target
        monkeypatch.setenv("NO_PROXY", "127.0.0.1,example.com")
        with OsvClient(api_base_url=target_url, max_retries=0) as client:
            assert client.query_packages([pkg]) == {}
        assert len(proxy_hits) == 1
        assert len(state.batch_calls) == 1

        # Verify NO_PROXY domain suffix, port, CIDR, and wildcard semantics
        monkeypatch.setenv("NO_PROXY", ".internal.corp,10.0.0.0/8,api.example.com:8443")
        assert _should_bypass_proxy("osv.internal.corp", 443)
        assert _should_bypass_proxy("internal.corp", 443)
        assert not _should_bypass_proxy("evilinternal.corp", 443)
        assert _should_bypass_proxy("10.12.34.56", 443)
        assert _should_bypass_proxy("api.example.com", 8443)
        assert not _should_bypass_proxy("api.example.com", 443)
    finally:
        proxy_server.shutdown()
        proxy_server.server_close()


def test_osv_client_concurrent_atomic_cache_and_querybatch_ttl(
    mock_osv_server: tuple[str, _MockOsvState],
    tmp_path: Path,
) -> None:
    base_url, state = mock_osv_server
    vuln_ids = [f"GHSA-conc-{i:02d}" for i in range(24)]
    for vid in vuln_ids:
        state.records[vid] = {"id": vid, "summary": f"Summary for {vid}"}
    state.vulns_by_pkg[("PyPI", "alpha", "1.0.0")] = vuln_ids[:12]
    state.vulns_by_pkg[("PyPI", "beta", "2.0.0")] = vuln_ids[12:]

    cache_dir = tmp_path / "atomic-cache"
    pkgs = [
        ExtractedPackage(ecosystem="PyPI", name="beta", version="2.0.0"),
        ExtractedPackage(ecosystem="PyPI", name="alpha", version="1.0.0"),
    ]
    with OsvClient(
        api_base_url=base_url,
        max_workers=8,
        cache_dir=cache_dir,
        cache_ttl_seconds=3600.0,
    ) as client:
        first = client.query_packages(pkgs)
        assert len(first[("PyPI", "alpha", "1.0.0")]) == 12
        assert len(first[("PyPI", "beta", "2.0.0")]) == 12
        assert len(state.batch_calls) == 1
        assert len(state.vuln_calls) == 24

        # Atomic cache writes must leave zero stray .tmp files and valid JSON everywhere
        tmp_leftovers = list(cache_dir.glob("*.tmp"))
        assert tmp_leftovers == []
        batch_files = list(cache_dir.glob("batch-*.json"))
        assert len(batch_files) == 1
        for cache_file in cache_dir.glob("*.json"):
            parsed = json.loads(cache_file.read_text(encoding="utf-8"))
            assert isinstance(parsed, dict)

        # Same package set in reversed order hits /v1/querybatch cache -> 0 POST & 0 GET
        state.batch_calls.clear()
        state.vuln_calls.clear()
        second = client.query_packages(list(reversed(pkgs)))
        assert state.batch_calls == []
        assert state.vuln_calls == []
        assert len(second[("PyPI", "alpha", "1.0.0")]) == 12

        # Expire batch cache mtime -> triggers fresh POST while hydrated vulns stay cached
        past = time.time() - 7200.0
        for bf in batch_files:
            os.utime(bf, (past, past))
        third = client.query_packages(pkgs)
        assert len(state.batch_calls) == 1
        assert state.vuln_calls == []
        assert len(third[("PyPI", "beta", "2.0.0")]) == 12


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
