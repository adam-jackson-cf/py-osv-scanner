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
from py_osv_scanner.parsers import UnsupportedLockfileError
from py_osv_scanner.scanner import OfflineScanError, scan_directory, scan_lockfiles
from py_osv_scanner.versions import (
    compare_versions,
    is_version_affected,
    is_version_in_range,
    normalize_pinned_version,
)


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


def test_osv_client_querybatch_pagination_and_caching(tmp_path: Path) -> None:
    """Verify OsvClient follows next_page_token across pages and caches full merged results."""
    batch_requests: list[list[dict[str, Any]]] = []
    vuln_requests: list[str] = []
    records = {
        f"GHSA-page-{i}": {"id": f"GHSA-page-{i}", "summary": f"Paged vuln {i}"}
        for i in range(1, 6)
    }

    class PaginatedHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            queries = payload.get("queries", [])
            batch_requests.append(queries)
            results: list[dict[str, Any]] = []
            for q in queries:
                name = str(q.get("package", {}).get("name", ""))
                tok = q.get("page_token")
                if name == "pkg-a":
                    if tok is None:
                        results.append({"vulns": [{"id": "GHSA-page-1"}], "next_page_token": "tok-a-2"})
                    elif tok == "tok-a-2":
                        results.append({"vulns": [{"id": "GHSA-page-2"}], "next_page_token": "tok-a-3"})
                    elif tok == "tok-a-3":
                        results.append({"vulns": [{"id": "GHSA-page-3"}]})
                    else:
                        results.append({})
                elif name == "pkg-b":
                    results.append({})
                elif name == "pkg-c":
                    if tok is None:
                        results.append({"vulns": [{"id": "GHSA-page-4"}], "next_page_token": "tok-c-2"})
                    elif tok == "tok-c-2":
                        # Include duplicate GHSA-page-4 to verify deduplication across pages
                        results.append({"vulns": [{"id": "GHSA-page-4"}, {"id": "GHSA-page-5"}]})
                    else:
                        results.append({})
                elif name == "pkg-loop":
                    results.append({"vulns": [{"id": "GHSA-page-1"}], "next_page_token": "stuck-tok"})
                else:
                    results.append({})
            body = json.dumps({"results": results}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            vid = self.path[len("/v1/vulns/") :]
            vuln_requests.append(vid)
            record = records.get(vid)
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

    server = ThreadingHTTPServer(("127.0.0.1", 0), PaginatedHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cache_dir = tmp_path / "paged-cache"
        pkgs = [
            ExtractedPackage(ecosystem="npm", name="pkg-a", version="1.0.0"),
            ExtractedPackage(ecosystem="npm", name="pkg-b", version="1.0.0"),
            ExtractedPackage(ecosystem="npm", name="pkg-c", version="1.0.0"),
        ]
        with OsvClient(
            api_base_url=f"http://127.0.0.1:{port}",
            cache_dir=cache_dir,
            max_retries=0,
        ) as client:
            first = client.query_packages(pkgs)
            # Page 1: 3 queries; Page 2: 2 queries (pkg-a, pkg-c); Page 3: 1 query (pkg-a)
            assert [len(req) for req in batch_requests] == [3, 2, 1]
            assert [q.get("page_token") for q in batch_requests[1]] == ["tok-a-2", "tok-c-2"]
            assert [q.get("page_token") for q in batch_requests[2]] == ["tok-a-3"]
            assert sorted(vuln_requests) == [
                "GHSA-page-1",
                "GHSA-page-2",
                "GHSA-page-3",
                "GHSA-page-4",
                "GHSA-page-5",
            ]
            assert {
                ident: [v["id"] for v in vulns] for ident, vulns in first.items()
            } == {
                ("npm", "pkg-a", "1.0.0"): ["GHSA-page-1", "GHSA-page-2", "GHSA-page-3"],
                ("npm", "pkg-c", "1.0.0"): ["GHSA-page-4", "GHSA-page-5"],
            }

            # Second call hits cached full combined result set (0 POSTs, 0 GETs)
            batch_requests.clear()
            vuln_requests.clear()
            second = client.query_packages(pkgs)
            assert batch_requests == []
            assert vuln_requests == []
            assert {
                ident: [v["id"] for v in vulns] for ident, vulns in second.items()
            } == {
                ("npm", "pkg-a", "1.0.0"): ["GHSA-page-1", "GHSA-page-2", "GHSA-page-3"],
                ("npm", "pkg-c", "1.0.0"): ["GHSA-page-4", "GHSA-page-5"],
            }

            # Repeated token loop raises OsvClientError
            with pytest.raises(OsvClientError, match="pagination loop"):
                client.query_packages(
                    [ExtractedPackage(ecosystem="npm", name="pkg-loop", version="1.0.0")]
                )
    finally:
        server.shutdown()
        server.server_close()


def test_version_range_unordered_events_and_tie_breaking(tmp_path: Path) -> None:
    """Verify is_version_in_range sorts unordered OSV events with sentinel and tie-break rules."""
    # Reversed [fixed, introduced]: 2.5.0 must NOT be affected
    reversed_range = {
        "type": "SEMVER",
        "events": [{"fixed": "2.0.0"}, {"introduced": "1.0.0"}],
    }
    assert {
        ver: is_version_in_range(ver, reversed_range, "npm")
        for ver in ("0.9.9", "1.0.0", "1.5.0", "2.0.0", "2.5.0")
    } == {
        "0.9.9": False,
        "1.0.0": True,
        "1.5.0": True,
        "2.0.0": False,
        "2.5.0": False,
    }

    # Sentinel "0" appearing after "fixed" must still sort first (even before 0.0.0-alpha)
    reversed_zero = {
        "type": "SEMVER",
        "events": [{"fixed": "0.1.0"}, {"introduced": "0"}],
    }
    assert {
        ver: is_version_in_range(ver, reversed_zero, "npm")
        for ver in ("0.0.0-alpha", "0.0.1", "0.1.0", "1.0.0")
    } == {
        "0.0.0-alpha": True,
        "0.0.1": True,
        "0.1.0": False,
        "1.0.0": False,
    }

    # Multiple scrambled intervals with both fixed and last_affected
    scrambled = {
        "type": "ECOSYSTEM",
        "events": [
            {"last_affected": "2.9.0"},
            {"fixed": "2.0.0"},
            {"introduced": "2.5.0"},
            {"introduced": "1.0.0"},
        ],
    }
    assert {
        ver: is_version_in_range(ver, scrambled, "PyPI")
        for ver in ("0.9.0", "1.0.0", "1.9.9", "2.0.0", "2.2.0", "2.5.0", "2.9.0", "2.9.1")
    } == {
        "0.9.0": False,
        "1.0.0": True,
        "1.9.9": True,
        "2.0.0": False,
        "2.2.0": False,
        "2.5.0": True,
        "2.9.0": True,
        "2.9.1": False,
    }

    # Tie-breaking: introduced == last_affected (reversed order) -> exact version IS affected
    single_ver = {
        "type": "ECOSYSTEM",
        "events": [{"last_affected": "1.0.0"}, {"introduced": "1.0.0"}],
    }
    assert {
        ver: is_version_in_range(ver, single_ver, "PyPI")
        for ver in ("0.9.9", "1.0.0", "1.0.1")
    } == {"0.9.9": False, "1.0.0": True, "1.0.1": False}

    # Tie-breaking: introduced == fixed (reversed order) -> fixed wins (not affected)
    empty_interval = {
        "type": "SEMVER",
        "events": [{"fixed": "1.0.0"}, {"introduced": "1.0.0"}],
    }
    assert {
        ver: is_version_in_range(ver, empty_interval, "npm")
        for ver in ("0.9.9", "1.0.0", "1.0.1")
    } == {"0.9.9": False, "1.0.0": False, "1.0.1": False}

    # Sentinel limit="*" appearing before introduced
    open_limit = {
        "type": "SEMVER",
        "events": [{"limit": "*"}, {"introduced": "1.0.0"}],
    }
    assert {
        ver: is_version_in_range(ver, open_limit, "npm")
        for ver in ("0.9.9", "1.0.0", "99.0.0")
    } == {"0.9.9": False, "1.0.0": True, "99.0.0": True}

    # OfflineOsvStore end-to-end check with unordered events + crates.io underscore/hyphen match
    db_dir = tmp_path / "unordered-db"
    crates_dir = db_dir / "crates.io"
    crates_dir.mkdir(parents=True)
    advisory = {
        "id": "RUSTSEC-2026-0001",
        "affected": [
            {
                "package": {"ecosystem": "crates.io", "name": "my-crate"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"fixed": "2.0.0"}, {"introduced": "1.0.0"}],
                    }
                ],
            }
        ],
    }
    (crates_dir / "RUSTSEC-2026-0001.json").write_text(json.dumps(advisory), encoding="utf-8")
    store = OfflineOsvStore(db_dir)
    res = store.query_packages(
        [
            ExtractedPackage(ecosystem="crates.io", name="my_crate", version="1.5.0"),
            ExtractedPackage(ecosystem="crates.io", name="my_crate", version="2.5.0"),
        ]
    )
    assert {k: [v["id"] for v in vs] for k, vs in res.items()} == {
        ("crates.io", "my_crate", "1.5.0"): ["RUSTSEC-2026-0001"],
    }


def test_scan_lockfiles_warns_and_continues_on_malformed_manifests(tmp_path: Path) -> None:
    """Per-file parse errors record warnings naming display_path and continue scanning."""
    db_root = tmp_path / "db"
    pypi_dir = db_root / "PyPI"
    pypi_dir.mkdir(parents=True)
    advisory = {
        "id": "PYSEC-2023-74",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "2.0.0"}, {"fixed": "2.31.0"}],
                    }
                ],
            }
        ],
    }
    (pypi_dir / "PYSEC-2023-74.json").write_text(json.dumps(advisory), encoding="utf-8")

    repo = tmp_path / "repo"
    (repo / "dotnet").mkdir(parents=True)
    (repo / "java").mkdir(parents=True)
    (repo / "rust").mkdir(parents=True)
    (repo / "js").mkdir(parents=True)
    (repo / "dotnet" / "Broken.csproj").write_text("<Project><Unclosed>", encoding="utf-8")
    (repo / "java" / "pom.xml").write_text(
        '<?xml version="1.0"?><!DOCTYPE foo><project/>', encoding="utf-8"
    )
    (repo / "rust" / "Cargo.toml").write_text("[dependencies\nbroken = =", encoding="utf-8")
    (repo / "js" / "package-lock.json").write_text("{not-json", encoding="utf-8")
    (repo / "requirements.txt").write_text("requests==2.30.0\n", encoding="utf-8")

    result = scan_directory(repo, offline=True, offline_db_path=db_root)
    assert [(s.source_path, [p.package.name for p in s.packages]) for s in result.results] == [
        ("requirements.txt", ["requests"]),
    ]
    assert [v["id"] for v in result.results[0].packages[0].vulnerabilities] == ["PYSEC-2023-74"]
    assert len(result.warnings) == 4
    warn_blob = "\n".join(result.warnings)
    for bad_rel in (
        "dotnet/Broken.csproj",
        "java/pom.xml",
        "rust/Cargo.toml",
        "js/package-lock.json",
    ):
        assert bad_rel in warn_blob

    # Explicit unsupported format still raises UnsupportedLockfileError
    unknown = repo / "unsupported.xyz"
    unknown.write_text("hello", encoding="utf-8")
    with pytest.raises(UnsupportedLockfileError):
        scan_lockfiles([unknown], offline=True, offline_db_path=db_root)


def test_offline_osv_store_does_not_false_positive_on_bracket_or_range_versions(
    tmp_path: Path,
) -> None:
    """Bracket/range/wildcard versions never parse as 0 in OfflineOsvStore or is_version_in_range."""
    assert normalize_pinned_version("[13.0.3]") == "13.0.3"
    assert normalize_pinned_version("[ 13.0.3 ]") == "13.0.3"
    assert normalize_pinned_version("[14.0.0,15.0.0)") == ""
    assert normalize_pinned_version("(1.0.0,2.0.0]") == ""
    assert normalize_pinned_version("14.*") == ""
    assert normalize_pinned_version("1.2.+") == ""
    assert normalize_pinned_version(">=1.0.0") == ""
    assert normalize_pinned_version("1.0.0+build.1") == "1.0.0+build.1"

    version_range = {
        "type": "ECOSYSTEM",
        "events": [{"introduced": "0"}, {"fixed": "13.0.2"}],
    }
    assert is_version_in_range("13.0.1", version_range, "NuGet") is True
    assert is_version_in_range("13.0.3", version_range, "NuGet") is False
    for unpinned in ("[13.0.3]", "[14.0.0,15.0.0)", "14.*", "1.2.+", ">=14.0.0"):
        assert is_version_in_range(unpinned, version_range, "NuGet") is False

    db_root = tmp_path / "nuget-db"
    nuget_dir = db_root / "NuGet"
    nuget_dir.mkdir(parents=True)
    advisory = {
        "id": "GHSA-5crp-9r3c-p9vr",
        "affected": [
            {
                "package": {"ecosystem": "NuGet", "name": "Newtonsoft.Json"},
                "ranges": [version_range],
            }
        ],
    }
    (nuget_dir / "GHSA-5crp-9r3c-p9vr.json").write_text(json.dumps(advisory), encoding="utf-8")

    # Even manually constructed ExtractedPackages with raw brackets/ranges must not match
    store = OfflineOsvStore(db_root)
    raw_res = store.query_packages(
        [
            ExtractedPackage(ecosystem="NuGet", name="Newtonsoft.Json", version="[13.0.3]"),
            ExtractedPackage(ecosystem="NuGet", name="Newtonsoft.Json", version="[14.0.0,15.0.0)"),
            ExtractedPackage(ecosystem="NuGet", name="Newtonsoft.Json", version="13.0.1"),
        ]
    )
    assert {k: [v["id"] for v in vs] for k, vs in raw_res.items()} == {
        ("NuGet", "Newtonsoft.Json", "13.0.1"): ["GHSA-5crp-9r3c-p9vr"],
    }

    # End-to-end .csproj scan: [13.0.3] unwrapped (clean), [13.0.1] unwrapped (vuln), ranges dropped
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "App.csproj").write_text(
        """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="[13.0.3]" />
    <PackageReference Include="RangeLib" Version="[14.0.0,15.0.0)" />
    <PackageReference Include="WildLib" Version="14.*" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    clean_scan = scan_directory(proj, offline=True, offline_db_path=db_root)
    assert [
        (p.package.name, p.package.version, len(p.vulnerabilities))
        for s in clean_scan.results
        for p in s.packages
    ] == [("Newtonsoft.Json", "13.0.3", 0)]


def test_offline_osv_store_loose_json_dir_loads_once_without_duplicates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Loose JSON directory loads once across multiple ecosystems and never duplicates advisories."""
    db_root = tmp_path / "loose-db"
    db_root.mkdir()
    advisories = [
        (
            "PYSEC-2023-74.json",
            {
                "id": "PYSEC-2023-74",
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "requests"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "2.0.0"}, {"fixed": "2.31.0"}],
                            }
                        ],
                    }
                ],
            },
        ),
        (
            "GHSA-npm-1.json",
            {
                "id": "GHSA-npm-1",
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "lodash"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [{"introduced": "0"}, {"fixed": "4.17.21"}],
                            }
                        ],
                    }
                ],
            },
        ),
        (
            "GO-2023-2102.json",
            {
                "id": "GO-2023-2102",
                "affected": [
                    {
                        "package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [{"introduced": "0"}, {"fixed": "0.17.0"}],
                            }
                        ],
                    }
                ],
            },
        ),
        # Duplicate advisory ID in a second file must also be deduplicated
        (
            "PYSEC-2023-74-copy.json",
            {
                "id": "PYSEC-2023-74",
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "requests"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "2.0.0"}, {"fixed": "2.31.0"}],
                            }
                        ],
                    }
                ],
            },
        ),
    ]
    for fname, payload in advisories:
        (db_root / fname).write_text(json.dumps(payload), encoding="utf-8")

    store = OfflineOsvStore(db_root)
    load_calls = 0
    orig_load = store._load_json_dir

    def counted_load(directory: Path) -> None:
        nonlocal load_calls
        load_calls += 1
        orig_load(directory)

    monkeypatch.setattr(store, "_load_json_dir", counted_load)

    result = store.query_packages(
        [
            ExtractedPackage(ecosystem="PyPI", name="requests", version="2.30.0"),
            ExtractedPackage(ecosystem="npm", name="lodash", version="4.17.20"),
            ExtractedPackage(ecosystem="Go", name="golang.org/x/net", version="0.16.0"),
        ]
    )
    assert load_calls == 1
    assert {ident: [v["id"] for v in vulns] for ident, vulns in result.items()} == {
        ("PyPI", "requests", "2.30.0"): ["PYSEC-2023-74"],
        ("npm", "lodash", "4.17.20"): ["GHSA-npm-1"],
        ("Go", "golang.org/x/net", "0.16.0"): ["GO-2023-2102"],
    }


def test_offline_osv_store_missing_ecosystem_does_not_block_subsequent_bundles(
    tmp_path: Path,
) -> None:
    """Querying a missing ecosystem before npm/PyPI bundles must still load subsequent bundles."""
    db_root = tmp_path / "eco-bundles"
    (db_root / "PyPI").mkdir(parents=True)
    (db_root / "npm").mkdir(parents=True)

    pypi_advisory = {
        "id": "PYSEC-2023-74",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "2.0.0"}, {"fixed": "2.31.0"}],
                    }
                ],
            }
        ],
    }
    npm_advisory = {
        "id": "GHSA-35jh-r3h4-6jhm",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "4.17.21"}],
                    }
                ],
            }
        ],
    }
    with zipfile.ZipFile(db_root / "PyPI" / "all.zip", "w") as zf:
        zf.writestr("PYSEC-2023-74.json", json.dumps(pypi_advisory))
    with zipfile.ZipFile(db_root / "npm" / "all.zip", "w") as zf:
        zf.writestr("GHSA-35jh-r3h4-6jhm.json", json.dumps(npm_advisory))

    store = OfflineOsvStore(db_root)
    result = store.query_packages(
        [
            # Missing ecosystem queried FIRST (no crates.io/all.zip or root JSONs)
            ExtractedPackage(ecosystem="crates.io", name="serde", version="1.0.197"),
            # Subsequent ecosystems MUST still load their respective all.zip bundles
            ExtractedPackage(ecosystem="npm", name="lodash", version="4.17.20"),
            ExtractedPackage(ecosystem="PyPI", name="requests", version="2.30.0"),
        ]
    )
    assert store._loaded_all is False
    assert store._loaded_root_json is True
    assert {ident: [v["id"] for v in vulns] for ident, vulns in result.items()} == {
        ("npm", "lodash", "4.17.20"): ["GHSA-35jh-r3h4-6jhm"],
        ("PyPI", "requests", "2.30.0"): ["PYSEC-2023-74"],
    }


def test_osv_client_advisory_cache_isolated_by_api_base_url(tmp_path: Path) -> None:
    """Per-advisory cache files key by api_base_url so mirrors sharing cache_dir do not collide."""

    def start_mirror(summary: str) -> tuple[ThreadingHTTPServer, str, list[str]]:
        hits: list[str] = []

        class MirrorHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                _ = (format, args)

            def do_GET(self) -> None:
                vid = self.path[len("/v1/vulns/") :]
                hits.append(vid)
                body = json.dumps({"id": vid, "summary": summary}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MirrorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, f"http://127.0.0.1:{srv.server_address[1]}", hits

    srv_a, url_a, hits_a = start_mirror("From mirror A")
    srv_b, url_b, hits_b = start_mirror("From mirror B")
    try:
        cache_dir = tmp_path / "shared-cache"
        with (
            OsvClient(api_base_url=url_a, cache_dir=cache_dir, max_retries=0) as client_a,
            OsvClient(api_base_url=url_b, cache_dir=cache_dir, max_retries=0) as client_b,
        ):
            assert client_a.fetch_vulnerability("GHSA-shared-1") == {
                "id": "GHSA-shared-1",
                "summary": "From mirror A",
            }
            assert client_b.fetch_vulnerability("GHSA-shared-1") == {
                "id": "GHSA-shared-1",
                "summary": "From mirror B",
            }
            assert hits_a == ["GHSA-shared-1"]
            assert hits_b == ["GHSA-shared-1"]

            # Second fetch for each mirror hits its own isolated cache entry (0 new GETs)
            assert client_a.fetch_vulnerability("GHSA-shared-1") == {
                "id": "GHSA-shared-1",
                "summary": "From mirror A",
            }
            assert client_b.fetch_vulnerability("GHSA-shared-1") == {
                "id": "GHSA-shared-1",
                "summary": "From mirror B",
            }
            assert hits_a == ["GHSA-shared-1"]
            assert hits_b == ["GHSA-shared-1"]
    finally:
        srv_a.shutdown()
        srv_a.server_close()
        srv_b.shutdown()
        srv_b.server_close()


def test_scan_lockfiles_emits_unresolved_maven_version_warnings(tmp_path: Path) -> None:
    """scan_lockfiles emits a warning in ScanResult.warnings for pom.xml deps with unresolved versions."""
    db_root = tmp_path / "db"
    db_root.mkdir()

    # 1. Mixed resolved + 2 unresolved deps -> emits warning with exact count=2
    mixed_repo = tmp_path / "mixed"
    mixed_repo.mkdir()
    (mixed_repo / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.2.0</version>
  </parent>
  <groupId>com.example</groupId>
  <artifactId>mixed</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.12</version>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>from-external-prop</artifactId>
      <version>${external.version}</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    mixed_res = scan_directory(mixed_repo, offline=True, offline_db_path=db_root)
    assert mixed_res.warnings == (
        "pom.xml: skipped 2 Maven dependency(ies) with unresolved versions "
        "(for example from an external parent or BOM)",
    )

    # 2. All deps unresolved (0 queryable packages) -> STILL emits warning
    only_unresolved_repo = tmp_path / "only-unresolved"
    (only_unresolved_repo / "sub").mkdir(parents=True)
    (only_unresolved_repo / "sub" / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>unres</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter</artifactId>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    only_res = scan_directory(only_unresolved_repo, offline=True, offline_db_path=db_root)
    assert only_res.warnings == (
        "sub/pom.xml: skipped 1 Maven dependency(ies) with unresolved versions "
        "(for example from an external parent or BOM)",
    )

    # 3. All deps resolved -> NO warning
    clean_repo = tmp_path / "clean"
    clean_repo.mkdir()
    (clean_repo / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>clean</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.12</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    clean_res = scan_directory(clean_repo, offline=True, offline_db_path=db_root)
    assert clean_res.warnings == ()
