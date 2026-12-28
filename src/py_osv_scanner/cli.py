"""Zero-dependency command-line interface for py-osv-scanner."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from py_osv_scanner import __version__
from py_osv_scanner.client import OsvClientError
from py_osv_scanner.grouping import to_osv_scanner_json
from py_osv_scanner.models import ExtractedPackage, ScanResult, SourceResult
from py_osv_scanner.parsers import UnsupportedLockfileError, extract_packages
from py_osv_scanner.scanner import OfflineScanError, scan_directory, scan_lockfiles


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="py-osv-scanner",
        description="Pure-Python lockfile parser and OSV vulnerability scanner.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"py-osv-scanner {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan lockfiles or directories for known OSV vulnerabilities.",
    )
    scan_parser.add_argument(
        "paths",
        nargs="*",
        help="Directories or files to scan (defaults to current directory when --lockfile is omitted).",
    )
    scan_parser.add_argument(
        "-L",
        "--lockfile",
        action="append",
        default=[],
        help="Explicit lockfile path or format:path spec (can be repeated).",
    )
    scan_parser.add_argument(
        "-f",
        "--format",
        choices=("json", "table"),
        default="table",
        help="Output format (default: table).",
    )
    scan_parser.add_argument(
        "--all-packages",
        action="store_true",
        help="Include clean packages as well as vulnerable packages in JSON output.",
    )
    scan_parser.add_argument(
        "--api-url",
        default=None,
        help="Override OSV API base URL (defaults to ENAIBLE_OSV_API_URL / OSV_API_URL / https://api.osv.dev).",
    )
    scan_parser.add_argument(
        "--offline",
        action="store_true",
        help="Disable network access (requires --offline-db).",
    )
    scan_parser.add_argument(
        "--offline-db",
        default=None,
        help="Path to local OSV ecosystem ZIP/JSON archive directory.",
    )
    scan_parser.add_argument(
        "--cache-dir",
        default=None,
        help="Optional directory for caching hydrated OSV vulnerability records.",
    )
    scan_parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="HTTP request timeout in seconds (default: 30).",
    )
    scan_parser.add_argument(
        "--scan-go-mod-version",
        action="store_true",
        help="Emit Go stdlib from go.mod go/toolchain directives (matches osv-scanner ScanGoModVersion).",
    )

    extract_parser = subparsers.add_parser(
        "extract",
        help="Extract dependencies from lockfiles offline without network calls.",
    )
    extract_parser.add_argument(
        "lockfiles",
        nargs="+",
        help="Lockfile paths or format:path specs to parse.",
    )
    extract_parser.add_argument(
        "-f",
        "--format",
        choices=("json", "table"),
        default="table",
        help="Output format (default: table).",
    )
    extract_parser.add_argument(
        "--scan-go-mod-version",
        action="store_true",
        help="Emit Go stdlib from go.mod go/toolchain directives (matches osv-scanner ScanGoModVersion).",
    )

    return parser


def _format_scan_table(scan_result: ScanResult) -> str:
    rows: list[tuple[str, str, str, str, str, str, str]] = []
    for source in scan_result.results:
        for pkg_res in source.packages:
            pkg = pkg_res.package
            for group in pkg_res.groups:
                fixed = ", ".join(group.fixed_versions) if group.fixed_versions else "-"
                score_str = f"{group.cvss_score:.1f}" if group.cvss_score is not None else "-"
                rows.append(
                    (
                        group.primary_id,
                        group.severity.upper(),
                        score_str,
                        pkg.ecosystem,
                        f"{pkg.name}@{pkg.version}",
                        fixed,
                        source.source_path,
                    )
                )
    if not rows:
        return "No vulnerabilities found."

    headers = ("ID", "SEVERITY", "CVSS", "ECOSYSTEM", "PACKAGE", "FIXED", "SOURCE")
    widths = [
        max(len(headers[i]), max(len(r[i]) for r in rows))
        for i in range(len(headers))
    ]
    sep = "  "
    lines = [
        sep.join(headers[i].ljust(widths[i]) for i in range(len(headers))),
        sep.join("-" * widths[i] for i in range(len(headers))),
    ]
    for row in rows:
        lines.append(sep.join(row[i].ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)


def _format_extract_table(packages: list[ExtractedPackage]) -> str:
    if not packages:
        return "No packages extracted."
    headers = ("ECOSYSTEM", "NAME", "VERSION", "SOURCE")
    rows = [(p.ecosystem, p.name, p.version, p.source_path) for p in packages]
    widths = [
        max(len(headers[i]), max(len(r[i]) for r in rows))
        for i in range(len(headers))
    ]
    sep = "  "
    lines = [
        sep.join(headers[i].ljust(widths[i]) for i in range(len(headers))),
        sep.join("-" * widths[i] for i in range(len(headers))),
    ]
    for row in rows:
        lines.append(sep.join(row[i].ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)


def _merge_scan_results(results: list[ScanResult]) -> ScanResult:
    sources: list[SourceResult] = []
    warnings_list: list[str] = []
    for res in results:
        sources.extend(res.results)
        warnings_list.extend(res.warnings)
    return ScanResult(results=tuple(sources), warnings=tuple(warnings_list))


def _cmd_scan(args: argparse.Namespace) -> int:
    cache_dir = Path(args.cache_dir) if args.cache_dir else None
    offline_db = Path(args.offline_db) if args.offline_db else None
    all_results: list[ScanResult] = []

    if args.lockfile:
        all_results.append(
            scan_lockfiles(
                args.lockfile,
                offline=bool(args.offline),
                offline_db_path=offline_db,
                api_base_url=args.api_url,
                timeout_seconds=float(args.timeout),
                cache_dir=cache_dir,
                scan_go_mod_version=bool(args.scan_go_mod_version),
            )
        )

    targets: list[str] = list(args.paths)
    if not targets and not args.lockfile:
        targets = ["."]

    for target in targets:
        all_results.append(
            scan_directory(
                target,
                offline=bool(args.offline),
                offline_db_path=offline_db,
                api_base_url=args.api_url,
                timeout_seconds=float(args.timeout),
                cache_dir=cache_dir,
                scan_go_mod_version=bool(args.scan_go_mod_version),
            )
        )

    merged = _merge_scan_results(all_results)
    for warn_msg in merged.warnings:
        print(f"warning: {warn_msg}", file=sys.stderr)

    if args.format == "json":
        payload = to_osv_scanner_json(merged, include_all_packages=bool(args.all_packages))
        print(json.dumps(payload, indent=2))
    else:
        print(_format_scan_table(merged))

    has_vulns = any(
        pkg.vulnerabilities
        for source in merged.results
        for pkg in source.packages
    )
    return 1 if has_vulns else 0


def _cmd_extract(args: argparse.Namespace) -> int:
    extracted: list[ExtractedPackage] = []
    for spec in args.lockfiles:
        extracted.extend(
            extract_packages(spec, scan_go_mod_version=bool(args.scan_go_mod_version))
        )

    if args.format == "json":
        payload = [
            {
                "ecosystem": p.ecosystem,
                "name": p.name,
                "version": p.version,
                "purl": p.purl,
                "source_path": p.source_path,
                "is_dev": p.is_dev,
            }
            for p in extracted
        ]
        print(json.dumps(payload, indent=2))
    else:
        print(_format_extract_table(extracted))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code (0=clean, 1=vulns, 2=error)."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "extract":
            return _cmd_extract(args)
    except (
        FileNotFoundError,
        OfflineScanError,
        OsvClientError,
        UnsupportedLockfileError,
        ValueError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
