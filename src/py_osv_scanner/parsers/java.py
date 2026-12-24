"""Java / JVM ecosystem manifest and lockfile parsers (Maven, Gradle)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from py_osv_scanner.models import ExtractedPackage

_PROP_RE = re.compile(r"\$\{([^}]+)\}")
_FORBIDDEN_XML_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_MAX_INTERPOLATION_DEPTH = 10


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _child_text(element: ET.Element, name: str) -> str | None:
    for child in element:
        if _local_tag(child.tag) == name and child.text is not None:
            return child.text.strip()
    return None


def _find_child(element: ET.Element, name: str) -> ET.Element | None:
    for child in element:
        if _local_tag(child.tag) == name:
            return child
    return None


def _interpolate(value: str, props: dict[str, str]) -> str:
    current = value
    for _ in range(_MAX_INTERPOLATION_DEPTH):
        if "${" not in current:
            break
        replaced = _PROP_RE.sub(lambda m: props.get(m.group(1), m.group(0)), current)
        if replaced == current:
            break
        current = replaced
    return current


def parse_pom_xml(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a Maven pom.xml safely without XML entity expansion."""
    raw_bytes = content.encode("utf-8", errors="replace")
    if _FORBIDDEN_XML_RE.search(raw_bytes):
        raise ValueError("pom.xml contains forbidden DOCTYPE/ENTITY declaration")

    root = ET.fromstring(content)
    props: dict[str, str] = {}

    parent_el = _find_child(root, "parent")
    parent_group = _child_text(parent_el, "groupId") if parent_el is not None else None
    parent_version = _child_text(parent_el, "version") if parent_el is not None else None
    if parent_group:
        props["project.parent.groupId"] = parent_group
        props["parent.groupId"] = parent_group
    if parent_version:
        props["project.parent.version"] = parent_version
        props["parent.version"] = parent_version

    project_group = _child_text(root, "groupId") or parent_group
    project_artifact = _child_text(root, "artifactId")
    project_version = _child_text(root, "version") or parent_version
    if project_group:
        props["project.groupId"] = project_group
        props["pom.groupId"] = project_group
    if project_artifact:
        props["project.artifactId"] = project_artifact
        props["pom.artifactId"] = project_artifact
    if project_version:
        props["project.version"] = project_version
        props["pom.version"] = project_version
        props["version"] = project_version

    props_el = _find_child(root, "properties")
    if props_el is not None:
        for prop in props_el:
            if prop.text is not None:
                props[_local_tag(prop.tag)] = prop.text.strip()

    # Resolve dependencyManagement versions
    managed: dict[tuple[str, str], str] = {}
    dep_mgmt = _find_child(root, "dependencyManagement")
    if dep_mgmt is not None:
        mgmt_deps = _find_child(dep_mgmt, "dependencies")
        if mgmt_deps is not None:
            for dep in mgmt_deps:
                if _local_tag(dep.tag) != "dependency":
                    continue
                gid = _child_text(dep, "groupId")
                aid = _child_text(dep, "artifactId")
                ver = _child_text(dep, "version")
                if gid and aid and ver:
                    managed[(_interpolate(gid, props), _interpolate(aid, props))] = _interpolate(
                        ver, props
                    )

    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    deps_el = _find_child(root, "dependencies")
    if deps_el is not None:
        for dep in deps_el:
            if _local_tag(dep.tag) != "dependency":
                continue
            gid = _child_text(dep, "groupId")
            aid = _child_text(dep, "artifactId")
            if not gid or not aid:
                continue
            resolved_gid = _interpolate(gid, props)
            resolved_aid = _interpolate(aid, props)
            raw_ver = _child_text(dep, "version")
            if raw_ver:
                resolved_ver = _interpolate(raw_ver, props)
            else:
                resolved_ver = managed.get((resolved_gid, resolved_aid), "")
            # Unresolved property placeholder -> empty version
            if "${" in resolved_ver:
                resolved_ver = ""
            scope = (_child_text(dep, "scope") or "").lower()
            pkg = ExtractedPackage(
                ecosystem="Maven",
                name=f"{resolved_gid}:{resolved_aid}",
                version=resolved_ver,
                source_path=source_path,
                is_dev=(scope == "test"),
            )
            if pkg.identity not in seen:
                seen.add(pkg.identity)
                packages.append(pkg)

    return packages


def parse_gradle_lockfile(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse gradle.lockfile and buildscript-gradle.lockfile."""
    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        coord = line.split("=", 1)[0].strip()
        parts = coord.split(":")
        if len(parts) < 3:
            continue
        group_id, artifact_id, version = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if not group_id or not artifact_id:
            continue
        pkg = ExtractedPackage(
            ecosystem="Maven",
            name=f"{group_id}:{artifact_id}",
            version=version,
            source_path=source_path,
        )
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            packages.append(pkg)
    return packages
