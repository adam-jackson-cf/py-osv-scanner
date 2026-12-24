"""OSV vulnerability API client (online/mirror) and offline local archive store."""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlparse

from py_osv_scanner.models import ExtractedPackage
from py_osv_scanner.parsers.python import normalize_pypi_name
from py_osv_scanner.versions import is_version_affected

DEFAULT_OSV_API_URL = "https://api.osv.dev"
DEFAULT_BATCH_SIZE = 1000
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_MAX_WORKERS = 8
_LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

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


class _StrictRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject redirects that downgrade scheme or cross unexpected hosts."""

    def __init__(self, expected_scheme: str, expected_host: str) -> None:
        super().__init__()
        self._expected_scheme = expected_scheme
        self._expected_host = expected_host

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        parsed = urlparse(newurl)
        new_scheme = parsed.scheme.lower()
        new_host = (parsed.hostname or "").lower()
        if new_scheme != "https" and not (
            new_scheme == self._expected_scheme and new_host in _LOCALHOST_HOSTS
        ):
            raise OsvClientError(
                f"Blocked redirect to insecure URL: {newurl!r}"
            )
        if new_host != self._expected_host:
            raise OsvClientError(
                f"Blocked cross-host redirect from {self._expected_host!r} to {new_host!r}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class OsvClient:
    """Pure-Python OSV batch API client with retries, HTTPS enforcement, and caching."""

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
        self.timeout_seconds = timeout_seconds
        self.batch_size = max(1, min(batch_size, 1000))
        self.max_retries = max(0, max_retries)
        self.max_workers = max(1, max_workers)
        self.cache_dir = cache_dir
        self.cache_ttl_seconds = cache_ttl_seconds
        self._transport = transport
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._sleep = sleep_fn
        self._opener = urllib.request.build_opener(
            _StrictRedirectHandler(self._expected_scheme, self._expected_host),
            urllib.request.HTTPSHandler(context=self._ssl_context),
        )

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
            "User-Agent": "py-osv-scanner/0.1.0",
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
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        with self._opener.open(req, timeout=self.timeout_seconds) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, resp.read()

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
        digest = hashlib.sha256(vuln_id.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def _read_cache(self, vuln_id: str) -> dict[str, Any] | None:
        path = self._cache_path(vuln_id)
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

    def _write_cache(self, vuln_id: str, record: dict[str, Any]) -> None:
        path = self._cache_path(vuln_id)
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(record), encoding="utf-8")
        except OSError:
            pass

    def fetch_vulnerability(self, vuln_id: str) -> dict[str, Any]:
        """Fetch a full OSV advisory record by ID (with optional disk cache)."""
        cached = self._read_cache(vuln_id)
        if cached is not None:
            return cached
        record = self._request_json("GET", f"/v1/vulns/{quote(vuln_id, safe='')}")
        self._write_cache(vuln_id, record)
        return record

    def query_packages(
        self,
        packages: Sequence[ExtractedPackage],
    ) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
        """Query OSV /v1/querybatch in chunks and hydrate deduplicated advisories."""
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
            response = self._request_json("POST", "/v1/querybatch", {"queries": queries})
            results = response.get("results")
            if not isinstance(results, list) or len(results) != len(chunk):
                raise OsvClientError(
                    f"OSV querybatch returned {len(results) if isinstance(results, list) else 'invalid'} "
                    f"results for {len(chunk)} queries"
                )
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
        self._loaded_ecosystems: set[str] = set()
        self._loaded_all = False

    def _index_record(self, record: dict[str, Any]) -> None:
        if record.get("withdrawn"):
            return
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
            self._load_json_dir(self.db_path)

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
