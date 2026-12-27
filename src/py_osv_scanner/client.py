"""OSV vulnerability API client (online/mirror) and offline local archive store."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import queue
import ssl
import threading
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urljoin, urlparse

from py_osv_scanner.models import ExtractedPackage
from py_osv_scanner.parsers.python import normalize_pypi_name
from py_osv_scanner.versions import is_version_affected

DEFAULT_OSV_API_URL = "https://api.osv.dev"
DEFAULT_BATCH_SIZE = 1000
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_MAX_WORKERS = 8
_POOL_MAX_PER_ORIGIN = 8
_MAX_REDIRECT_HOPS = 5
_BATCH_CACHE_SCHEMA_VERSION = 1
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_STALE_CONN_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    http.client.CannotSendRequest,
    ConnectionResetError,
    BrokenPipeError,
)

TransportFn = Callable[
    [str, str, bytes | None, dict[str, str], float],
    tuple[int, dict[str, str], bytes],
]


class OsvClientError(RuntimeError):
    """Raised when querying the OSV API or offline store fails."""


class VulnerabilitySource(Protocol):
    """Protocol implemented by both online OsvClient and OfflineOsvStore."""

    def query_packages(
        self, packages: Sequence[ExtractedPackage]
    ) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
        """Return mapping from (ecosystem, name, version) to full OSV advisories."""
        ...


def resolve_api_base_url(api_base_url: str | None = None) -> str:
    """Resolve OSV API base URL from explicit arg or environment variables."""
    resolved = (
        api_base_url
        or os.environ.get("ENAIBLE_OSV_API_URL")
        or os.environ.get("OSV_API_URL")
        or DEFAULT_OSV_API_URL
    )
    return resolved.rstrip("/")


def validate_api_base_url(
    url: str,
    *,
    allow_insecure_localhost: bool = True,
    allow_insecure_http: bool = False,
) -> str:
    """Validate that an OSV API base URL uses HTTPS (or permitted localhost HTTP)."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Invalid OSV API URL (missing host): {url!r}")
    if scheme == "https":
        return url.rstrip("/")
    if scheme == "http" and (
        allow_insecure_http or (allow_insecure_localhost and host in _LOCALHOST_HOSTS)
    ):
        return url.rstrip("/")
    raise ValueError(
        f"Refusing insecure OSV API URL {url!r}: HTTPS is required "
        "(use https:// for mirrors or localhost for local testing)."
    )


def _parse_no_proxy_entry(raw_entry: str) -> tuple[str, int | None]:
    entry = raw_entry.strip().lower()
    if not entry:
        return "", None
    if entry.startswith("["):
        end_bracket = entry.find("]")
        if end_bracket != -1:
            host = entry[1:end_bracket]
            rest = entry[end_bracket + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, None
    if ":" in entry and entry.count(":") == 1:
        host_part, port_part = entry.rsplit(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)
    return entry, None


def _should_bypass_proxy(host: str, port: int) -> bool:
    raw = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    if not raw.strip():
        return False
    norm_host = host.strip().lower().strip("[]")
    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        target_ip = ipaddress.ip_address(norm_host)
    except ValueError:
        target_ip = None

    for item in raw.split(","):
        pattern, pattern_port = _parse_no_proxy_entry(item)
        if not pattern:
            continue
        if pattern == "*":
            return True
        if pattern_port is not None and pattern_port != port:
            continue
        if "/" in pattern and target_ip is not None:
            try:
                if target_ip in ipaddress.ip_network(pattern, strict=False):
                    return True
            except ValueError:
                pass
            continue
        bare = pattern.lstrip(".")
        if not bare:
            continue
        if norm_host == bare or norm_host.endswith(f".{bare}"):
            return True
    return False


def _resolve_proxy_url(scheme: str, host: str, port: int) -> str | None:
    if _should_bypass_proxy(host, port):
        return None
    env_vars = (
        ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
        if scheme == "https"
        else ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
    )
    for var in env_vars:
        val = os.environ.get(var, "").strip()
        if val:
            return val
    return None


def _validate_redirect_target(
    new_url: str,
    *,
    expected_scheme: str,
    expected_host: str,
    allow_insecure_http: bool = False,
) -> tuple[str, str, int, str]:
    parsed = urlparse(new_url)
    new_scheme = parsed.scheme.lower()
    new_host = (parsed.hostname or "").lower()
    if not new_host or new_scheme not in ("https", "http"):
        raise OsvClientError(f"Blocked redirect to insecure URL: {new_url!r}")
    if new_scheme != "https" and not (
        allow_insecure_http
        or (new_scheme == expected_scheme and new_host in _LOCALHOST_HOSTS)
    ):
        raise OsvClientError(f"Blocked redirect to insecure URL: {new_url!r}")
    if new_host != expected_host:
        raise OsvClientError(
            f"Blocked cross-host redirect from {expected_host!r} to {new_host!r}"
        )
    port = parsed.port or (443 if new_scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return new_scheme, new_host, port, path


class _StrictRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject redirects that downgrade scheme or cross unexpected hosts."""

    def __init__(
        self,
        expected_scheme: str,
        expected_host: str,
        *,
        allow_insecure_http: bool = False,
    ) -> None:
        super().__init__()
        self._expected_scheme = expected_scheme
        self._expected_host = expected_host
        self._allow_insecure_http = allow_insecure_http

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        _validate_redirect_target(
            newurl,
            expected_scheme=self._expected_scheme,
            expected_host=self._expected_host,
            allow_insecure_http=self._allow_insecure_http,
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _PooledHttpTransport:
    """Thread-safe keep-alive HTTP/HTTPS connection pool with strict redirect checks."""

    def __init__(
        self,
        *,
        expected_scheme: str,
        expected_host: str,
        allow_insecure_http: bool = False,
        ssl_context: ssl.SSLContext | None = None,
        max_per_origin: int = _POOL_MAX_PER_ORIGIN,
    ) -> None:
        self._expected_scheme = expected_scheme
        self._expected_host = expected_host
        self._allow_insecure_http = allow_insecure_http
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._max_per_origin = max(1, max_per_origin)
        self._lock = threading.Lock()
        self._pools: dict[
            tuple[str, str, int], queue.LifoQueue[http.client.HTTPConnection]
        ] = {}

    def _pool_for(
        self, scheme: str, host: str, port: int
    ) -> queue.LifoQueue[http.client.HTTPConnection]:
        key = (scheme, host, port)
        with self._lock:
            pool = self._pools.get(key)
            if pool is None:
                pool = queue.LifoQueue(maxsize=self._max_per_origin)
                self._pools[key] = pool
            return pool

    def _acquire(
        self, scheme: str, host: str, port: int, timeout: float
    ) -> tuple[http.client.HTTPConnection, bool]:
        pool = self._pool_for(scheme, host, port)
        try:
            conn = pool.get_nowait()
            conn.timeout = timeout
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
            return conn, True
        except queue.Empty:
            if scheme == "https":
                return (
                    http.client.HTTPSConnection(
                        host, port, timeout=timeout, context=self._ssl_context
                    ),
                    False,
                )
            return http.client.HTTPConnection(host, port, timeout=timeout), False

    def _release(
        self,
        scheme: str,
        host: str,
        port: int,
        conn: http.client.HTTPConnection,
    ) -> None:
        pool = self._pool_for(scheme, host, port)
        try:
            pool.put_nowait(conn)
        except queue.Full:
            conn.close()

    def _read_response(
        self,
        origin: tuple[str, str, int],
        conn: http.client.HTTPConnection,
    ) -> tuple[int, dict[str, str], bytes]:
        scheme, host, port = origin
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        status = int(resp.status)
        if status in _REDIRECT_STATUSES and resp_headers.get("location"):
            # Drain redirect body only when bounded; ignore peer resets on early close.
            if (
                resp.will_close
                or resp_headers.get("connection", "").lower() == "close"
                or (
                    "content-length" not in resp_headers
                    and "transfer-encoding" not in resp_headers
                )
            ):
                conn.close()
                return status, resp_headers, b""
            try:
                raw = resp.read()
            except OSError:
                conn.close()
                return status, resp_headers, b""
            self._release(scheme, host, port, conn)
            return status, resp_headers, raw

        raw = resp.read()
        if resp.will_close or resp_headers.get("connection", "").lower() == "close":
            conn.close()
        else:
            self._release(scheme, host, port, conn)
        return status, resp_headers, raw

    def _send_once(
        self,
        origin: tuple[str, str, int],
        method: str,
        path: str,
        body: bytes | None,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, dict[str, str], bytes]:
        scheme, host, port = origin
        conn, reused = self._acquire(scheme, host, port, timeout)
        req_headers = dict(headers)
        req_headers.setdefault("Connection", "keep-alive")
        try:
            conn.request(method, path, body=body, headers=req_headers)
            return self._read_response(origin, conn)
        except _STALE_CONN_ERRORS:
            conn.close()
            if not reused:
                raise
            # Reconnect once on a stale pooled keep-alive socket.
            fresh = (
                http.client.HTTPSConnection(
                    host, port, timeout=timeout, context=self._ssl_context
                )
                if scheme == "https"
                else http.client.HTTPConnection(host, port, timeout=timeout)
            )
            try:
                fresh.request(method, path, body=body, headers=req_headers)
                return self._read_response(origin, fresh)
            except Exception:
                fresh.close()
                raise
        except Exception:
            conn.close()
            raise

    def send(
        self,
        method: str,
        url: str,
        body: bytes | None,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, dict[str, str], bytes]:
        cur_url = url
        cur_method = method.upper()
        cur_body = body
        cur_headers = dict(headers)
        scheme, host, port, path = _validate_redirect_target(
            cur_url,
            expected_scheme=self._expected_scheme,
            expected_host=self._expected_host,
            allow_insecure_http=self._allow_insecure_http,
        )

        for _ in range(_MAX_REDIRECT_HOPS + 1):
            try:
                status, resp_headers, raw = self._send_once(
                    (scheme, host, port),
                    cur_method,
                    path,
                    cur_body,
                    cur_headers,
                    timeout,
                )
            except http.client.HTTPException as exc:
                raise urllib.error.URLError(str(exc)) from exc

            location = resp_headers.get("location", "").strip()
            if status not in _REDIRECT_STATUSES or not location:
                return status, resp_headers, raw

            cur_url = urljoin(cur_url, location)
            scheme, host, port, path = _validate_redirect_target(
                cur_url,
                expected_scheme=self._expected_scheme,
                expected_host=self._expected_host,
                allow_insecure_http=self._allow_insecure_http,
            )
            # Match RFC 9110 / _StrictRedirectHandler: never resend POST on 301/302/303.
            if status in (301, 302, 303) and cur_method == "POST":
                cur_method = "GET"
                cur_body = None
                cur_headers = {
                    k: v
                    for k, v in cur_headers.items()
                    if k.lower() not in ("content-type", "content-length")
                }

        raise OsvClientError(f"Too many redirects for OSV API {url}")

    def close(self) -> None:
        with self._lock:
            pools = list(self._pools.values())
            self._pools.clear()
        for pool in pools:
            while True:
                try:
                    pool.get_nowait().close()
                except queue.Empty:
                    break


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON to ``path`` using a sibling temp file + os.replace."""
    tmp_path: Path | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_name = f".{path.name}.{os.getpid()}.{threading.get_ident()}.{time.monotonic_ns()}.tmp"
        tmp_path = path.with_name(tmp_name)
        tmp_path.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp_path, path)
    except OSError:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _client_user_agent() -> str:
    import py_osv_scanner

    return f"py-osv-scanner/{py_osv_scanner.__version__}"


class OsvClient:
    """Pure-Python OSV batch API client with keep-alive pooling, proxy support, retries, and caching."""

    def __init__(
        self,
        *,
        api_base_url: str | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        batch_size: int = DEFAULT_BATCH_SIZE,
        max_retries: int = DEFAULT_MAX_RETRIES,
        max_workers: int = DEFAULT_MAX_WORKERS,
        cache_dir: Path | None = None,
        cache_ttl_seconds: float = 3600.0,
        allow_insecure_localhost: bool = True,
        allow_insecure_http: bool = False,
        transport: TransportFn | None = None,
        ssl_context: ssl.SSLContext | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        raw_url = resolve_api_base_url(api_base_url)
        self.api_base_url = validate_api_base_url(
            raw_url,
            allow_insecure_localhost=allow_insecure_localhost,
            allow_insecure_http=allow_insecure_http,
        )
        parsed = urlparse(self.api_base_url)
        self._expected_scheme = parsed.scheme.lower()
        self._expected_host = (parsed.hostname or "").lower()
        self._allow_insecure_http = allow_insecure_http
        self.timeout_seconds = timeout_seconds
        self.batch_size = max(1, min(batch_size, 1000))
        self.max_retries = max(0, max_retries)
        self.max_workers = max(1, max_workers)
        self.cache_dir = cache_dir
        self.cache_ttl_seconds = cache_ttl_seconds
        self._transport = transport
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._sleep = sleep_fn
        self._pool = _PooledHttpTransport(
            expected_scheme=self._expected_scheme,
            expected_host=self._expected_host,
            allow_insecure_http=self._allow_insecure_http,
            ssl_context=self._ssl_context,
            max_per_origin=max(_POOL_MAX_PER_ORIGIN, self.max_workers),
        )

    def close(self) -> None:
        """Close all pooled keep-alive HTTP/HTTPS connections."""
        self._pool.close()

    def __enter__(self) -> OsvClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.api_base_url}{path}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/json",
            "User-Agent": _client_user_agent(),
        }
        if body is not None:
            headers["Content-Type"] = "application/json"

        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                status, resp_headers, raw_bytes = self._send(method, url, body, headers)
            except urllib.error.HTTPError as exc:
                status = exc.code
                resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
                if status in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    self._sleep(self._backoff_seconds(attempt, resp_headers))
                    last_error = exc
                    continue
                detail = exc.read().decode("utf-8", errors="replace")[:300]
                raise OsvClientError(f"OSV API HTTP {status} for {url}: {detail}") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt < self.max_retries:
                    self._sleep(self._backoff_seconds(attempt, {}))
                    last_error = exc
                    continue
                raise OsvClientError(f"OSV API request failed for {url}: {exc}") from exc

            if status in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                self._sleep(self._backoff_seconds(attempt, resp_headers))
                last_error = OsvClientError(f"OSV API HTTP {status} for {url}")
                continue
            if status < 200 or status >= 300:
                detail = raw_bytes.decode("utf-8", errors="replace")[:300]
                raise OsvClientError(f"OSV API HTTP {status} for {url}: {detail}")
            try:
                parsed: Any = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise OsvClientError(f"Invalid JSON from OSV API {url}: {exc}") from exc
            if not isinstance(parsed, dict):
                raise OsvClientError(f"Unexpected non-object JSON from OSV API {url}")
            return parsed

        raise OsvClientError(f"OSV API request exhausted retries for {url}: {last_error}")

    def _send(
        self,
        method: str,
        url: str,
        body: bytes | None,
        headers: dict[str, str],
    ) -> tuple[int, dict[str, str], bytes]:
        if self._transport is not None:
            return self._transport(method, url, body, headers, self.timeout_seconds)

        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        proxy_url = _resolve_proxy_url(scheme, host, port)
        if proxy_url is not None:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({scheme: proxy_url}),
                _StrictRedirectHandler(
                    self._expected_scheme,
                    self._expected_host,
                    allow_insecure_http=self._allow_insecure_http,
                ),
                urllib.request.HTTPSHandler(context=self._ssl_context),
            )
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            with opener.open(req, timeout=self.timeout_seconds) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), resp_headers, resp.read()

        return self._pool.send(method, url, body, headers, self.timeout_seconds)

    @staticmethod
    def _backoff_seconds(attempt: int, headers: dict[str, str]) -> float:
        retry_after = headers.get("retry-after")
        if retry_after:
            try:
                val = float(retry_after)
                if 0.0 <= val <= 30.0:
                    return val
            except ValueError:
                pass
        return float(min(0.25 * (2**attempt), 8.0))

    def _cache_path(self, vuln_id: str) -> Path | None:
        if self.cache_dir is None:
            return None
        raw = json.dumps(
            {"api": self.api_base_url, "id": vuln_id},
            separators=(",", ":"),
            sort_keys=True,
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def _batch_cache_path(self, queries: list[dict[str, Any]]) -> Path | None:
        if self.cache_dir is None:
            return None
        raw = json.dumps(
            {
                "v": _BATCH_CACHE_SCHEMA_VERSION,
                "api": self.api_base_url,
                "queries": queries,
            },
            separators=(",", ":"),
            sort_keys=True,
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return self.cache_dir / f"batch-{digest}.json"

    def _read_cache_file(self, path: Path | None) -> dict[str, Any] | None:
        if path is None or not path.is_file():
            return None
        try:
            age = time.time() - path.stat().st_mtime
            if age > self.cache_ttl_seconds:
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError):
            return None

    def _read_cache(self, vuln_id: str) -> dict[str, Any] | None:
        return self._read_cache_file(self._cache_path(vuln_id))

    def _write_cache(self, vuln_id: str, record: dict[str, Any]) -> None:
        path = self._cache_path(vuln_id)
        if path is None:
            return
        _write_json_atomic(path, record)

    def fetch_vulnerability(self, vuln_id: str) -> dict[str, Any]:
        """Fetch a full OSV advisory record by ID (with optional disk cache)."""
        cached = self._read_cache(vuln_id)
        if cached is not None:
            return cached
        record = self._request_json("GET", f"/v1/vulns/{quote(vuln_id, safe='')}")
        self._write_cache(vuln_id, record)
        return record

    _MAX_BATCH_PAGES = 100

    def _query_batch_with_pagination(
        self, queries: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Execute POST /v1/querybatch and follow next_page_token until exhausted."""
        response = self._request_json("POST", "/v1/querybatch", {"queries": queries})
        raw_results = response.get("results")
        if not isinstance(raw_results, list) or len(raw_results) != len(queries):
            raise OsvClientError(
                f"OSV querybatch returned {len(raw_results) if isinstance(raw_results, list) else 'invalid'} "
                f"results for {len(queries)} queries"
            )

        merged_vulns: list[list[dict[str, Any]]] = [[] for _ in queries]
        seen_ids: list[set[str]] = [set() for _ in queries]
        seen_tokens: list[set[str]] = [set() for _ in queries]

        def ingest(indices: list[int], entries: list[Any]) -> dict[int, str]:
            next_tokens: dict[int, str] = {}
            for orig_idx, entry in zip(indices, entries, strict=True):
                if not isinstance(entry, dict):
                    continue
                vulns = entry.get("vulns")
                if isinstance(vulns, list):
                    for item in vulns:
                        if not isinstance(item, dict) or not item.get("id"):
                            continue
                        vid = str(item["id"])
                        if vid not in seen_ids[orig_idx]:
                            seen_ids[orig_idx].add(vid)
                            merged_vulns[orig_idx].append(item)
                raw_token = entry.get("next_page_token")
                if isinstance(raw_token, str) and raw_token:
                    if raw_token in seen_tokens[orig_idx]:
                        raise OsvClientError(
                            f"OSV querybatch pagination loop detected for query index {orig_idx}"
                        )
                    seen_tokens[orig_idx].add(raw_token)
                    next_tokens[orig_idx] = raw_token
            return next_tokens

        pending_tokens = ingest(list(range(len(queries))), raw_results)
        pages = 1
        while pending_tokens:
            if pages >= self._MAX_BATCH_PAGES:
                raise OsvClientError(
                    f"OSV querybatch exceeded maximum pagination depth ({self._MAX_BATCH_PAGES})"
                )
            pages += 1
            page_indices = sorted(pending_tokens)
            page_queries = [
                {**queries[idx], "page_token": pending_tokens[idx]}
                for idx in page_indices
            ]
            page_response = self._request_json(
                "POST", "/v1/querybatch", {"queries": page_queries}
            )
            page_results = page_response.get("results")
            if not isinstance(page_results, list) or len(page_results) != len(page_queries):
                raise OsvClientError(
                    f"OSV querybatch returned {len(page_results) if isinstance(page_results, list) else 'invalid'} "
                    f"results for {len(page_queries)} paginated queries"
                )
            pending_tokens = ingest(page_indices, page_results)

        return [{"vulns": vulns} if vulns else {} for vulns in merged_vulns]

    def query_packages(
        self,
        packages: Sequence[ExtractedPackage],
    ) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
        """Query OSV /v1/querybatch in chunks (with optional TTL disk cache) and hydrate advisories."""
        unique_pkgs: list[ExtractedPackage] = []
        seen: set[tuple[str, str, str]] = set()
        for pkg in packages:
            if not pkg.version and not pkg.commit:
                continue
            if pkg.identity not in seen:
                seen.add(pkg.identity)
                unique_pkgs.append(pkg)

        if not unique_pkgs:
            return {}

        unique_pkgs.sort(
            key=lambda p: (p.ecosystem, p.name, p.version, p.commit or "")
        )

        pkg_vuln_ids: dict[tuple[str, str, str], list[str]] = {}
        all_vuln_ids: set[str] = set()

        for start in range(0, len(unique_pkgs), self.batch_size):
            chunk = unique_pkgs[start : start + self.batch_size]
            queries: list[dict[str, Any]] = []
            for pkg in chunk:
                if pkg.commit and not pkg.version:
                    queries.append({"commit": pkg.commit})
                else:
                    queries.append(
                        {
                            "package": {
                                "name": pkg.name,
                                "ecosystem": pkg.ecosystem,
                            },
                            "version": pkg.version,
                        }
                    )
            batch_cache_path = self._batch_cache_path(queries)
            cached_batch = self._read_cache_file(batch_cache_path)
            if (
                cached_batch is not None
                and isinstance(cached_batch.get("results"), list)
                and len(cached_batch["results"]) == len(chunk)
            ):
                results = cached_batch["results"]
            else:
                results = self._query_batch_with_pagination(queries)
                if batch_cache_path is not None:
                    _write_json_atomic(batch_cache_path, {"results": results})
            for pkg, res_entry in zip(chunk, results, strict=True):
                if not isinstance(res_entry, dict):
                    continue
                vulns = res_entry.get("vulns") or []
                if not isinstance(vulns, list):
                    continue
                ids = [str(v["id"]) for v in vulns if isinstance(v, dict) and v.get("id")]
                if ids:
                    pkg_vuln_ids[pkg.identity] = ids
                    all_vuln_ids.update(ids)

        if not all_vuln_ids:
            return {}

        hydrated: dict[str, dict[str, Any]] = {}
        if self.max_workers <= 1 or len(all_vuln_ids) <= 1:
            for vid in sorted(all_vuln_ids):
                hydrated[vid] = self.fetch_vulnerability(vid)
        else:
            with ThreadPoolExecutor(
                max_workers=min(self.max_workers, len(all_vuln_ids))
            ) as executor:
                futures = {
                    executor.submit(self.fetch_vulnerability, vid): vid
                    for vid in sorted(all_vuln_ids)
                }
                for future in as_completed(futures):
                    vid = futures[future]
                    hydrated[vid] = future.result()

        output: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        for identity, ids in pkg_vuln_ids.items():
            output[identity] = [hydrated[vid] for vid in ids if vid in hydrated]
        return output


def _canonical_index_key(ecosystem: str, package_name: str) -> tuple[str, str]:
    eco_low = ecosystem.strip().lower()
    if eco_low == "pypi":
        return (eco_low, normalize_pypi_name(package_name))
    if eco_low == "crates.io":
        return (eco_low, package_name.strip().lower().replace("_", "-"))
    return (eco_low, package_name.strip().lower())


class OfflineOsvStore:
    """Air-gap offline OSV vulnerability store backed by local ZIP/JSON archives.

    Supports official OSV ecosystem bundles downloaded from:
    ``https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip``
    as well as directories of raw OSV ``*.json`` records.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if not self.db_path.exists():
            raise FileNotFoundError(f"Offline OSV database path not found: {self.db_path}")
        self._index: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._indexed_ids: dict[tuple[str, str], set[str]] = {}
        self._loaded_ecosystems: set[str] = set()
        self._loaded_root_json = False
        self._loaded_all = False

    def _index_record(self, record: dict[str, Any]) -> None:
        if record.get("withdrawn"):
            return
        vid = str(record.get("id") or "")
        seen_keys: set[tuple[str, str]] = set()
        for affected in record.get("affected", []) or []:
            if not isinstance(affected, dict):
                continue
            pkg = affected.get("package")
            if not isinstance(pkg, dict):
                continue
            eco = pkg.get("ecosystem")
            name = pkg.get("name")
            if not isinstance(eco, str) or not isinstance(name, str):
                continue
            key = _canonical_index_key(eco, name)
            if key not in seen_keys:
                seen_keys.add(key)
                bucket_ids = self._indexed_ids.setdefault(key, set())
                if vid and vid in bucket_ids:
                    continue
                if vid:
                    bucket_ids.add(vid)
                self._index.setdefault(key, []).append(record)

    def _load_zip(self, zip_path: Path) -> None:
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.namelist():
                if not member.endswith(".json") or member.endswith("/"):
                    continue
                try:
                    data = json.loads(zf.read(member).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if isinstance(data, dict) and data.get("id"):
                    self._index_record(data)

    def _load_json_dir(self, directory: Path) -> None:
        for json_file in sorted(directory.glob("*.json")):
            try:
                data = json.loads(json_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and data.get("id"):
                self._index_record(data)

    def _ensure_loaded(self, ecosystem: str) -> None:
        eco_key = ecosystem.lower()
        if self._loaded_all or eco_key in self._loaded_ecosystems:
            return

        if self.db_path.is_file() and self.db_path.suffix.lower() == ".zip":
            self._load_zip(self.db_path)
            self._loaded_all = True
            return

        loaded_any = False
        # Check ecosystem-specific layouts first
        candidates_zip = [
            self.db_path / ecosystem / "all.zip",
            self.db_path / f"{ecosystem}.zip",
        ]
        for zpath in candidates_zip:
            if zpath.is_file():
                self._load_zip(zpath)
                loaded_any = True

        eco_dir = self.db_path / ecosystem
        if eco_dir.is_dir():
            self._load_json_dir(eco_dir)
            loaded_any = True

        # Fallback: top-level all.zip or loose JSONs directly inside db_path
        if not loaded_any:
            top_zip = self.db_path / "all.zip"
            if top_zip.is_file():
                self._load_zip(top_zip)
                self._loaded_all = True
                return
            if not self._loaded_root_json:
                self._load_json_dir(self.db_path)
                self._loaded_root_json = True

        self._loaded_ecosystems.add(eco_key)

    def query_packages(
        self,
        packages: Sequence[ExtractedPackage],
    ) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
        """Evaluate packages locally against offline OSV archives."""
        output: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        seen: set[tuple[str, str, str]] = set()
        for pkg in packages:
            if not pkg.version or pkg.identity in seen:
                continue
            seen.add(pkg.identity)
            self._ensure_loaded(pkg.ecosystem)
            key = _canonical_index_key(pkg.ecosystem, pkg.name)
            candidates = self._index.get(key, ())
            matched: list[dict[str, Any]] = []
            for record in candidates:
                for affected in record.get("affected", []) or []:
                    if not isinstance(affected, dict):
                        continue
                    aff_pkg = affected.get("package") or {}
                    if not isinstance(aff_pkg, dict):
                        continue
                    aff_eco = str(aff_pkg.get("ecosystem") or "")
                    aff_name = str(aff_pkg.get("name") or "")
                    if _canonical_index_key(aff_eco, aff_name) != key:
                        continue
                    if is_version_affected(pkg.version, affected, pkg.ecosystem):
                        matched.append(record)
                        break
            if matched:
                output[pkg.identity] = matched
        return output
