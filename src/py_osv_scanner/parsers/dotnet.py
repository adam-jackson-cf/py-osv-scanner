"""NuGet / .NET ecosystem lockfile and manifest parsers (NuGet)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from py_osv_scanner.models import ExtractedPackage
from py_osv_scanner.versions import normalize_pinned_version

_MSBUILD_PROP_RE = re.compile(r"\$\(([^)]+)\)")
_FORBIDDEN_XML_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_MAX_INTERPOLATION_DEPTH = 10
_MAX_ANCESTOR_DEPTH = 16


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _parse_xml_safe(content: str, label: str) -> ET.Element:
    raw_bytes = content.encode("utf-8", errors="replace")
    if _FORBIDDEN_XML_RE.search(raw_bytes):
        raise ValueError(f"{label} contains forbidden DOCTYPE/ENTITY declaration")
    return ET.fromstring(content)


def _interpolate_msbuild(value: str, props: dict[str, str]) -> str:
    current = value.strip()
    for _ in range(_MAX_INTERPOLATION_DEPTH):
        if "$(" not in current:
            break
        replaced = _MSBUILD_PROP_RE.sub(
            lambda m: props.get(m.group(1).strip(), m.group(0)), current
        )
        if replaced == current:
            break
        current = replaced
    return current


def _collect_msbuild_props(root: ET.Element) -> dict[str, str]:
    props: dict[str, str] = {}
    for elem in root.iter():
        if _local_tag(elem.tag) != "PropertyGroup":
            continue
        for child in elem:
            name = _local_tag(child.tag)
            text = (child.text or "").strip()
            if name and text:
                props[name] = text
    return props


def _extract_version_from_elem(elem: ET.Element) -> str:
    ver = (
        elem.attrib.get("VersionOverride")
        or elem.attrib.get("Version")
        or ""
    ).strip()
    if ver:
        return ver
    for child in elem:
        if _local_tag(child.tag) == "Version" and child.text and child.text.strip():
            return child.text.strip()
    return ""


def parse_packages_lock_json(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse NuGet packages.lock.json."""
    data = json.loads(content)
    if not isinstance(data, dict):
        return []
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, dict):
        return []

    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    for _framework, fw_deps in dependencies.items():
        if not isinstance(fw_deps, dict):
            continue
        for raw_name, meta in fw_deps.items():
            if not isinstance(raw_name, str) or not raw_name.strip() or not isinstance(meta, dict):
                continue
            version = str(meta.get("resolved") or "").strip()
            pkg = ExtractedPackage(
                ecosystem="NuGet",
                name=raw_name.strip(),
                version=version,
                source_path=source_path,
            )
            if pkg.identity not in seen:
                seen.add(pkg.identity)
                packages.append(pkg)
    return packages


def _parse_cpm_root(
    root: ET.Element,
) -> tuple[dict[str, str], dict[str, str], list[tuple[str, str]]]:
    """Return (props, package_versions_lower_map, global_or_direct_refs) from Directory.Packages.props."""
    props = _collect_msbuild_props(root)
    package_versions: dict[str, str] = {}
    global_refs: list[tuple[str, str]] = []
    for elem in root.iter():
        tag = _local_tag(elem.tag)
        if tag not in ("PackageVersion", "PackageReference", "GlobalPackageReference"):
            continue
        name = (elem.attrib.get("Include") or elem.attrib.get("Update") or "").strip()
        if not name:
            continue
        raw_ver = _extract_version_from_elem(elem)
        if not raw_ver:
            continue
        if tag == "PackageVersion":
            package_versions[name.lower()] = raw_ver
        else:
            global_refs.append((name, raw_ver))
    return props, package_versions, global_refs


def _safe_resolve(path: Path) -> Path | None:
    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError):
        return None


def _is_within_root(candidate: Path, root_resolved: Path | None) -> bool:
    if root_resolved is None:
        return True
    resolved_candidate = _safe_resolve(candidate)
    if resolved_candidate is None:
        return False
    try:
        return resolved_candidate.is_relative_to(root_resolved)
    except ValueError:
        return False


def _load_ancestor_build_props(
    base_dir: Path,
    scan_root: Path | None,
) -> dict[str, str]:
    """Walk ancestor directories from ``base_dir`` up to ``scan_root`` for Directory.Build.props."""
    props: dict[str, str] = {}
    root_resolved = _safe_resolve(scan_root) if scan_root is not None else None
    start = _safe_resolve(base_dir)
    if start is None or (scan_root is not None and root_resolved is None):
        return props

    for depth, directory in enumerate((start, *start.parents)):
        if depth > _MAX_ANCESTOR_DEPTH:
            break
        if root_resolved is not None and not directory.is_relative_to(root_resolved):
            break
        build_props_file = _safe_resolve(directory / "Directory.Build.props")
        if (
            build_props_file is not None
            and build_props_file.is_file()
            and _is_within_root(build_props_file, root_resolved)
        ):
            try:
                text = build_props_file.read_text(encoding="utf-8", errors="replace")
                build_root = _parse_xml_safe(text, "Directory.Build.props")
            except (OSError, ET.ParseError, ValueError):
                build_root = None
            if build_root is not None:
                for key, val in _collect_msbuild_props(build_root).items():
                    props.setdefault(key, val)
        if root_resolved is not None and directory == root_resolved:
            break
    return props


def parse_directory_packages_props(
    content: str,
    source_path: str = "",
    *,
    base_dir: Path | None = None,
    scan_root: Path | None = None,
) -> list[ExtractedPackage]:
    """Parse NuGet Central Package Management Directory.Packages.props."""
    root = _parse_xml_safe(content, "Directory.Packages.props")
    if base_dir is None and source_path:
        candidate = Path(source_path)
        if candidate.is_file():
            base_dir = candidate.parent

    props: dict[str, str] = {}
    if base_dir is not None:
        props.update(_load_ancestor_build_props(base_dir, scan_root))
    props.update(_collect_msbuild_props(root))

    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    for elem in root.iter():
        tag = _local_tag(elem.tag)
        if tag not in ("PackageVersion", "PackageReference", "GlobalPackageReference"):
            continue
        name = (elem.attrib.get("Include") or elem.attrib.get("Update") or "").strip()
        if not name:
            continue
        raw_ver = _extract_version_from_elem(elem)
        ver = _interpolate_msbuild(raw_ver, props) if raw_ver else ""
        if not ver or "$(" in ver:
            continue
        ver = normalize_pinned_version(ver)
        if not ver:
            continue
        pkg = ExtractedPackage(
            ecosystem="NuGet",
            name=name,
            version=ver,
            source_path=source_path,
        )
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            packages.append(pkg)
    return packages


def _load_ancestor_cpm(
    base_dir: Path,
    scan_root: Path | None,
) -> tuple[dict[str, str], dict[str, str], list[tuple[str, str]]]:
    """Walk ancestor directories from ``base_dir`` up to ``scan_root`` for CPM and Build props."""
    props: dict[str, str] = {}
    central_versions: dict[str, str] = {}
    global_refs: list[tuple[str, str]] = []
    root_resolved = _safe_resolve(scan_root) if scan_root is not None else None
    start = _safe_resolve(base_dir)
    if start is None or (scan_root is not None and root_resolved is None):
        return props, central_versions, global_refs

    for depth, directory in enumerate((start, *start.parents)):
        if depth > _MAX_ANCESTOR_DEPTH:
            break
        if root_resolved is not None and not directory.is_relative_to(root_resolved):
            break
        props_file = _safe_resolve(directory / "Directory.Packages.props")
        if (
            props_file is not None
            and props_file.is_file()
            and _is_within_root(props_file, root_resolved)
        ):
            try:
                text = props_file.read_text(encoding="utf-8", errors="replace")
                cpm_root = _parse_xml_safe(text, "Directory.Packages.props")
            except (OSError, ET.ParseError, ValueError):
                cpm_root = None
            if cpm_root is not None:
                c_props, c_versions, c_globals = _parse_cpm_root(cpm_root)
                for key, val in c_props.items():
                    props.setdefault(key, val)
                for key, val in c_versions.items():
                    central_versions.setdefault(key, val)
                global_refs.extend(c_globals)
        build_props_file = _safe_resolve(directory / "Directory.Build.props")
        if (
            build_props_file is not None
            and build_props_file.is_file()
            and _is_within_root(build_props_file, root_resolved)
        ):
            try:
                text = build_props_file.read_text(encoding="utf-8", errors="replace")
                build_root = _parse_xml_safe(text, "Directory.Build.props")
            except (OSError, ET.ParseError, ValueError):
                build_root = None
            if build_root is not None:
                for key, val in _collect_msbuild_props(build_root).items():
                    props.setdefault(key, val)
        if root_resolved is not None and directory == root_resolved:
            break
    return props, central_versions, global_refs


def parse_csproj(
    content: str,
    source_path: str = "",
    *,
    base_dir: Path | None = None,
    scan_root: Path | None = None,
) -> list[ExtractedPackage]:
    """Parse a .NET .csproj manifest with MSBuild $(Prop) and ancestor Directory.Packages.props support."""
    root = _parse_xml_safe(content, ".csproj")
    if base_dir is None and source_path:
        candidate = Path(source_path)
        if candidate.is_file():
            base_dir = candidate.parent

    ancestor_props: dict[str, str] = {}
    central_versions: dict[str, str] = {}
    global_refs: list[tuple[str, str]] = []
    if base_dir is not None:
        ancestor_props, central_versions, global_refs = _load_ancestor_cpm(
            base_dir, scan_root
        )

    props = dict(ancestor_props)
    props.update(_collect_msbuild_props(root))

    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    for elem in root.iter():
        if _local_tag(elem.tag) != "PackageReference":
            continue
        name = (elem.attrib.get("Include") or elem.attrib.get("Update") or "").strip()
        if not name:
            continue
        raw_ver = _extract_version_from_elem(elem)
        ver = _interpolate_msbuild(raw_ver, props) if raw_ver else ""
        if not ver:
            central = central_versions.get(name.lower(), "")
            ver = _interpolate_msbuild(central, props) if central else ""
        if not ver or "$(" in ver:
            continue
        ver = normalize_pinned_version(ver)
        if not ver:
            continue
        pkg = ExtractedPackage(
            ecosystem="NuGet",
            name=name,
            version=ver,
            source_path=source_path,
        )
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            packages.append(pkg)

    for g_name, g_raw_ver in global_refs:
        ver = _interpolate_msbuild(g_raw_ver, props)
        if not ver or "$(" in ver:
            continue
        ver = normalize_pinned_version(ver)
        if not ver:
            continue
        pkg = ExtractedPackage(
            ecosystem="NuGet",
            name=g_name,
            version=ver,
            source_path=source_path,
        )
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            packages.append(pkg)

    return packages
