"""Java / JVM ecosystem manifest and lockfile parsers (Maven, Gradle)."""

from __future__ import annotations

import os
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from py_osv_scanner.models import ExtractedPackage
from py_osv_scanner.versions import normalize_pinned_version

_PROP_RE = re.compile(r"\$\{([^}]+)\}")
_FORBIDDEN_XML_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_MAX_INTERPOLATION_DEPTH = 10
_MAX_GRADLE_INTERP_DEPTH = 5
GRADLE_SCRIPT_NAMES = frozenset({"build.gradle", "build.gradle.kts"})
GRADLE_LOCKFILE_NAMES = frozenset({"gradle.lockfile", "buildscript-gradle.lockfile"})
_GRADLE_BASE_CFGS = (
    r"implementation|api|compileOnly|runtimeOnly|compile|runtime"
    r"|annotationProcessor|kapt|ksp"
)
_GRADLE_SUFFIX_CFGS = (
    r"Implementation|Api|CompileOnly|RuntimeOnly|Compile|Runtime"
    r"|AnnotationProcessor|Kapt|Ksp"
)
_GRADLE_CFG_PATTERN = (
    rf"(?:{_GRADLE_BASE_CFGS}|[a-z][A-Za-z0-9]*(?:{_GRADLE_SUFFIX_CFGS}))"
)
_GRADLE_STRING_DEP_RE = re.compile(
    rf"\b(?P<cfg>{_GRADLE_CFG_PATTERN})"
    r"""(?:\s*\(\s*|\s+)(?P<q>['"])(?P<coord>[^'"\r\n]+)(?P=q)"""
)
_GRADLE_PAREN_MAP_DEP_RE = re.compile(
    rf"\b(?P<cfg>{_GRADLE_CFG_PATTERN})\s*\((?P<body>[^()]*)\)"
)
_GRADLE_GROOVY_MAP_DEP_RE = re.compile(
    rf"\b(?P<cfg>{_GRADLE_CFG_PATTERN})[ \t]+(?P<body>[^\r\n;{{}}]+)"
)
_GRADLE_MAP_KV_RE = re.compile(
    r"""\b(?P<key>group|name|version)\s*(?::|=)\s*(?P<q>['"])(?P<val>[^'"\r\n]+)(?P=q)"""
)
_GRADLE_PROP_ASSIGN_RE = re.compile(
    r"""\b(?:(?:val|var|def)\s+|ext\.)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<q>['"])(?P<val>[^'"\r\n]+)(?P=q)"""
)
_GRADLE_EXTRA_ASSIGN_RE = re.compile(
    r"""\b(?:extra|ext)\[\s*(?P<kq>['"])(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)(?P=kq)\s*\]\s*=\s*(?P<vq>['"])(?P<val>[^'"\r\n]+)(?P=vq)"""
)
_GRADLE_INTERP_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_.-]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_DEFAULT_POM_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "vendor",
        "target",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)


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


def _parse_pom_xml_safe(content: str) -> ET.Element:
    raw_bytes = content.encode("utf-8", errors="replace")
    if _FORBIDDEN_XML_RE.search(raw_bytes):
        raise ValueError("pom.xml contains forbidden DOCTYPE/ENTITY declaration")
    return ET.fromstring(content)


def _interpolate(value: str, props: dict[str, str]) -> str:
    current = value
    for _ in range(_MAX_INTERPOLATION_DEPTH):
        if "${" not in current:
            break
        replaced = _PROP_RE.sub(lambda m: props.get(m.group(1).strip(), m.group(0)), current)
        if replaced == current:
            break
        current = replaced
    return current


def _safe_resolve(path: Path) -> Path | None:
    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError):
        return None


def _is_within_root(candidate: Path, scan_root: Path | None) -> bool:
    if scan_root is None:
        return True
    resolved_candidate = _safe_resolve(candidate)
    resolved_root = _safe_resolve(scan_root)
    if resolved_candidate is None or resolved_root is None:
        return False
    try:
        return resolved_candidate.is_relative_to(resolved_root)
    except ValueError:
        return False


def index_repo_poms(
    scan_root: Path,
    *,
    excluded_dirs: frozenset[str] = _DEFAULT_POM_SKIP_DIRS,
) -> dict[str, Path]:
    """Index all pom.xml files under ``scan_root`` by ``groupId:artifactId:version``."""
    resolved_root = _safe_resolve(scan_root)
    if resolved_root is None:
        return {}
    index: dict[str, Path] = {}
    candidates: list[Path] = []
    for current_str, dirnames, filenames in os.walk(resolved_root, topdown=True):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded_dirs)
        if "pom.xml" in filenames:
            candidate = _safe_resolve(Path(current_str) / "pom.xml")
            if candidate is not None and _is_within_root(candidate, resolved_root):
                candidates.append(candidate)

    parsed_roots: dict[Path, ET.Element | None] = {}
    props_cache: dict[Path, dict[str, str]] = {}

    def get_root(pom_path: Path) -> ET.Element | None:
        if pom_path not in parsed_roots:
            if not _is_within_root(pom_path, resolved_root):
                parsed_roots[pom_path] = None
                return None
            try:
                text = pom_path.read_text(encoding="utf-8", errors="replace")
                parsed_roots[pom_path] = _parse_pom_xml_safe(text)
            except (OSError, ET.ParseError, ValueError):
                parsed_roots[pom_path] = None
        return parsed_roots[pom_path]

    def resolve_props(pom_path: Path, stack: frozenset[Path]) -> dict[str, str]:
        if pom_path in props_cache:
            return props_cache[pom_path]
        root = get_root(pom_path)
        if root is None:
            props_cache[pom_path] = {}
            return {}

        parent_props: dict[str, str] = {}
        parent_el = _find_child(root, "parent")
        parent_group = _child_text(parent_el, "groupId") if parent_el is not None else None
        parent_version = _child_text(parent_el, "version") if parent_el is not None else None
        if parent_el is not None:
            rel_el = _find_child(parent_el, "relativePath")
            rel_text = (rel_el.text or "").strip() if rel_el is not None else "../pom.xml"
            if rel_text:
                parent_path = _safe_resolve(pom_path.parent / rel_text)
                if parent_path is not None and parent_path.is_dir():
                    parent_path = _safe_resolve(parent_path / "pom.xml")
                if (
                    parent_path is not None
                    and parent_path.is_file()
                    and _is_within_root(parent_path, resolved_root)
                    and parent_path not in stack
                ):
                    parent_props = resolve_props(parent_path, stack | {parent_path})

        props = dict(parent_props)
        if parent_group:
            props["project.parent.groupId"] = parent_group
            props["parent.groupId"] = parent_group
        if parent_version:
            props["project.parent.version"] = parent_version
            props["parent.version"] = parent_version

        group_id = _child_text(root, "groupId") or parent_group or props.get("project.groupId") or ""
        artifact_id = _child_text(root, "artifactId") or ""
        version = _child_text(root, "version") or parent_version or props.get("project.version") or ""
        if group_id:
            props["project.groupId"] = group_id
            props["pom.groupId"] = group_id
        if artifact_id:
            props["project.artifactId"] = artifact_id
            props["pom.artifactId"] = artifact_id
        if version:
            props["project.version"] = version
            props["pom.version"] = version
            props["version"] = version
        props_el = _find_child(root, "properties")
        if props_el is not None:
            for prop in props_el:
                if prop.text is not None:
                    props[_local_tag(prop.tag)] = prop.text.strip()

        props_cache[pom_path] = props
        return props

    for pom in sorted(candidates):
        root = get_root(pom)
        if root is None:
            continue
        props = resolve_props(pom, frozenset({pom}))
        parent_el = _find_child(root, "parent")
        parent_group = _child_text(parent_el, "groupId") if parent_el is not None else None
        parent_version = _child_text(parent_el, "version") if parent_el is not None else None
        group_id = _child_text(root, "groupId") or parent_group or props.get("project.groupId") or ""
        artifact_id = _child_text(root, "artifactId") or ""
        version = _child_text(root, "version") or parent_version or props.get("project.version") or ""

        resolved_gid = _interpolate(group_id, props)
        resolved_aid = _interpolate(artifact_id, props)
        resolved_ver = _interpolate(version, props)
        if (
            resolved_gid
            and resolved_aid
            and resolved_ver
            and "${" not in resolved_gid
            and "${" not in resolved_aid
            and "${" not in resolved_ver
        ):
            index.setdefault(
                f"{resolved_gid}:{resolved_aid}:{resolved_ver}",
                pom,
            )
    return index


def _extract_raw_deps(root: ET.Element) -> list[tuple[str, str, str | None, str]]:
    deps: list[tuple[str, str, str | None, str]] = []
    deps_el = _find_child(root, "dependencies")
    if deps_el is None:
        return deps
    for dep in deps_el:
        if _local_tag(dep.tag) != "dependency":
            continue
        gid = _child_text(dep, "groupId")
        aid = _child_text(dep, "artifactId")
        if not gid or not aid:
            continue
        raw_ver = _child_text(dep, "version")
        scope = (_child_text(dep, "scope") or "").lower()
        deps.append((gid, aid, raw_ver, scope))
    return deps


def _resolve_pom_context(
    root: ET.Element,
    *,
    base_dir: Path | None,
    scan_root: Path | None,
    repo_poms: dict[str, Path] | None,
    visited: frozenset[Path],
    inherited_props: dict[str, str] | None = None,
) -> tuple[
    dict[str, str],
    dict[tuple[str, str], str],
    list[tuple[str, str, str | None, str]],
    dict[str, Path] | None,
]:
    parent_props: dict[str, str] = {}
    parent_managed: dict[tuple[str, str], str] = {}
    parent_deps: list[tuple[str, str, str | None, str]] = []

    parent_el = _find_child(root, "parent")
    parent_group = _child_text(parent_el, "groupId") if parent_el is not None else None
    parent_version = _child_text(parent_el, "version") if parent_el is not None else None

    if parent_el is not None and base_dir is not None:
        rel_el = _find_child(parent_el, "relativePath")
        rel_text = (rel_el.text or "").strip() if rel_el is not None else "../pom.xml"
        if rel_text:
            parent_path = _safe_resolve(base_dir / rel_text)
            if parent_path is not None and parent_path.is_dir():
                parent_path = _safe_resolve(parent_path / "pom.xml")
            if (
                parent_path is not None
                and parent_path.is_file()
                and _is_within_root(parent_path, scan_root)
                and parent_path not in visited
            ):
                try:
                    parent_text = parent_path.read_text(encoding="utf-8", errors="replace")
                    parent_root = _parse_pom_xml_safe(parent_text)
                except (OSError, ET.ParseError, ValueError):
                    parent_root = None
                if parent_root is not None:
                    parent_props, parent_managed, parent_deps, repo_poms = _resolve_pom_context(
                        parent_root,
                        base_dir=parent_path.parent,
                        scan_root=scan_root,
                        repo_poms=repo_poms,
                        visited=visited | {parent_path},
                    )

    props: dict[str, str] = dict(inherited_props) if inherited_props else {}
    props.update(parent_props)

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

    own_direct_managed: dict[tuple[str, str], str] = {}
    own_bom_managed: dict[tuple[str, str], str] = {}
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
                if not gid or not aid or not ver:
                    continue
                resolved_gid = _interpolate(gid, props)
                resolved_aid = _interpolate(aid, props)
                resolved_ver = _interpolate(ver, props)
                scope = (_child_text(dep, "scope") or "").lower()
                dep_type = (_child_text(dep, "type") or "").lower()
                if scope == "import" and dep_type == "pom":
                    coord = f"{resolved_gid}:{resolved_aid}:{resolved_ver}"
                    if repo_poms is None and (scan_root is not None or base_dir is not None):
                        search_root = scan_root if scan_root is not None else base_dir
                        assert search_root is not None
                        repo_poms = index_repo_poms(search_root)
                    bom_path = repo_poms.get(coord) if repo_poms is not None else None
                    if (
                        bom_path is not None
                        and _is_within_root(bom_path, scan_root)
                        and bom_path not in visited
                    ):
                        try:
                            bom_text = bom_path.read_text(encoding="utf-8", errors="replace")
                            bom_root = _parse_pom_xml_safe(bom_text)
                        except (OSError, ET.ParseError, ValueError):
                            bom_root = None
                        if bom_root is not None:
                            _bom_props, bom_managed, _bom_deps, repo_poms = _resolve_pom_context(
                                bom_root,
                                base_dir=bom_path.parent,
                                scan_root=scan_root,
                                repo_poms=repo_poms,
                                visited=visited | {bom_path},
                                inherited_props=props,
                            )
                            for key, val in bom_managed.items():
                                own_bom_managed.setdefault(key, val)
                    continue
                own_direct_managed[(resolved_gid, resolved_aid)] = resolved_ver

    managed: dict[tuple[str, str], str] = dict(parent_managed)
    managed.update(own_bom_managed)
    managed.update(own_direct_managed)

    own_deps = _extract_raw_deps(root)
    own_by_coord: dict[tuple[str, str], tuple[str, str, str | None, str]] = {}
    for gid, aid, raw_ver, scope in own_deps:
        dep_key = (_interpolate(gid, props), _interpolate(aid, props))
        existing = own_by_coord.get(dep_key)
        if existing is None:
            own_by_coord[dep_key] = (gid, aid, raw_ver, scope)
        elif existing[3] == "test" and scope != "test":
            own_by_coord[dep_key] = (gid, aid, raw_ver or existing[2], scope)
        elif existing[2] is None and raw_ver is not None and existing[3] == scope:
            own_by_coord[dep_key] = (gid, aid, raw_ver, scope)

    merged_by_coord: dict[tuple[str, str], tuple[str, str, str | None, str]] = {}
    for gid, aid, raw_ver, scope in parent_deps:
        dep_key = (_interpolate(gid, props), _interpolate(aid, props))
        merged_by_coord[dep_key] = (gid, aid, raw_ver, scope)
    for dep_key, dep_entry in own_by_coord.items():
        merged_by_coord[dep_key] = dep_entry

    return props, managed, list(merged_by_coord.values()), repo_poms


def parse_pom_xml(
    content: str,
    source_path: str = "",
    *,
    base_dir: Path | None = None,
    scan_root: Path | None = None,
    repo_poms: dict[str, Path] | None = None,
) -> list[ExtractedPackage]:
    """Parse a Maven pom.xml safely with parent POM and sibling BOM resolution."""
    root = _parse_pom_xml_safe(content)
    initial_visited: set[Path] = set()
    if base_dir is None and source_path:
        candidate = Path(source_path)
        if candidate.is_file():
            base_dir = candidate.parent
            initial_visited.add(candidate.resolve(strict=False))
    elif base_dir is not None:
        pom_candidate = (base_dir / "pom.xml").resolve(strict=False)
        if pom_candidate.is_file():
            initial_visited.add(pom_candidate)

    props, managed, raw_deps, _ = _resolve_pom_context(
        root,
        base_dir=base_dir,
        scan_root=scan_root,
        repo_poms=repo_poms,
        visited=frozenset(initial_visited),
    )

    by_identity: dict[tuple[str, str, str], ExtractedPackage] = {}
    order: list[tuple[str, str, str]] = []
    for gid, aid, raw_ver, scope in raw_deps:
        resolved_gid = _interpolate(gid, props)
        resolved_aid = _interpolate(aid, props)
        if raw_ver:
            resolved_ver = _interpolate(raw_ver, props)
        else:
            managed_ver = managed.get((resolved_gid, resolved_aid), "")
            resolved_ver = _interpolate(managed_ver, props) if managed_ver else ""
        resolved_ver = "" if "${" in resolved_ver else normalize_pinned_version(resolved_ver)
        pkg = ExtractedPackage(
            ecosystem="Maven",
            name=f"{resolved_gid}:{resolved_aid}",
            version=resolved_ver,
            source_path=source_path,
            is_dev=(scope == "test"),
        )
        existing = by_identity.get(pkg.identity)
        if existing is None:
            by_identity[pkg.identity] = pkg
            order.append(pkg.identity)
        elif existing.is_dev and not pkg.is_dev:
            by_identity[pkg.identity] = pkg

    return [by_identity[ident] for ident in order]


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


def _extract_catalog_version(raw: Any) -> str:
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, dict):
        for key in ("strictly", "require", "prefer"):
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def parse_gradle_version_catalog(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a Gradle Version Catalog file (libs.versions.toml / *.versions.toml)."""
    data = tomllib.loads(content)

    raw_versions = data.get("versions")
    versions: dict[str, str] = {}
    if isinstance(raw_versions, dict):
        for alias, raw_val in raw_versions.items():
            ver = _extract_catalog_version(raw_val)
            if ver:
                versions[str(alias)] = ver

    raw_libraries = data.get("libraries")
    if not isinstance(raw_libraries, dict):
        return []

    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    for entry in raw_libraries.values():
        coord = ""
        version = ""
        if isinstance(entry, str):
            parts = [p.strip() for p in entry.split(":")]
            if len(parts) >= 2 and parts[0] and parts[1]:
                coord = f"{parts[0]}:{parts[1]}"
                version = parts[2] if len(parts) >= 3 else ""
        elif isinstance(entry, dict):
            module = entry.get("module")
            if isinstance(module, str) and ":" in module:
                g, a = (part.strip() for part in module.split(":", 1))
                if g and a:
                    coord = f"{g}:{a}"
            else:
                group = entry.get("group")
                name = entry.get("name")
                if isinstance(group, str) and isinstance(name, str) and group.strip() and name.strip():
                    coord = f"{group.strip()}:{name.strip()}"

            raw_ver = entry.get("version")
            if isinstance(raw_ver, str):
                version = raw_ver.strip()
            elif isinstance(raw_ver, dict):
                ref = raw_ver.get("ref")
                if isinstance(ref, str):
                    version = versions.get(ref.strip(), "")
                else:
                    version = _extract_catalog_version(raw_ver)

        if not coord:
            continue
        version = normalize_pinned_version(version)
        pkg = ExtractedPackage(
            ecosystem="Maven",
            name=coord,
            version=version,
            source_path=source_path,
        )
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            packages.append(pkg)
    return packages


def _scan_gradle_block_comment(
    text: str, start: int, *, nested: bool
) -> tuple[str, int]:
    length = len(text)
    depth = 1
    idx = start + 2
    newlines = 0
    while idx < length and depth > 0:
        pair = text[idx : idx + 2]
        if nested and pair == "/*":
            depth += 1
            idx += 2
        elif pair == "*/":
            depth -= 1
            idx += 2
        else:
            if text[idx] == "\n":
                newlines += 1
            idx += 1
    return ("\n" * newlines if newlines else " "), idx


def _scan_gradle_string(text: str, start: int, *, is_kotlin: bool) -> int:
    length = len(text)
    quote = text[start]
    if text[start : start + 3] == quote * 3 and (quote == '"' or not is_kotlin):
        delim = quote * 3
        idx = start + 3
        while idx < length:
            if text.startswith(delim, idx):
                return idx + 3
            idx += 2 if not is_kotlin and text[idx] == "\\" else 1
        return length
    idx = start + 1
    while idx < length:
        ch = text[idx]
        if ch in (quote, "\n"):
            return idx + 1
        if ch == "\\":
            idx += (
                3
                if idx + 2 < length and text[idx + 1] == "\r" and text[idx + 2] == "\n"
                else 2
            )
        else:
            idx += 1
    return length


def _strip_gradle_comments(text: str, *, is_kotlin: bool = False) -> str:
    """Strip // and /* */ comments from Gradle Groovy/Kotlin scripts while preserving string literals."""
    length = len(text)
    out: list[str] = []
    idx = 0
    while idx < length:
        pair = text[idx : idx + 2]
        if pair == "//":
            nl = text.find("\n", idx + 2)
            idx = length if nl == -1 else nl
            out.append(" ")
        elif pair == "/*":
            replacement, idx = _scan_gradle_block_comment(text, idx, nested=is_kotlin)
            out.append(replacement)
        elif text[idx] in ("'", '"'):
            end = _scan_gradle_string(text, idx, is_kotlin=is_kotlin)
            out.append(text[idx:end])
            idx = end
        else:
            out.append(text[idx])
            idx += 1
    return "".join(out)


def _extract_gradle_props(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for match in _GRADLE_PROP_ASSIGN_RE.finditer(text):
        props[match.group("key")] = match.group("val")
    for match in _GRADLE_EXTRA_ASSIGN_RE.finditer(text):
        props[match.group("key")] = match.group("val")
    return props


def _resolve_gradle_props(value: str, props: dict[str, str]) -> str:
    resolved = value.strip()
    for _ in range(_MAX_GRADLE_INTERP_DEPTH):
        if "$" not in resolved:
            break
        updated = _GRADLE_INTERP_RE.sub(
            lambda m: props.get(m.group(1) or m.group(2) or "", m.group(0)),
            resolved,
        )
        if updated == resolved:
            break
        resolved = updated
    return resolved


def _clean_gradle_version(raw_ver: str, props: dict[str, str]) -> str:
    ver = _resolve_gradle_props(raw_ver, props)
    if "@" in ver:
        ver = ver.split("@", 1)[0].strip()
    if not ver or "$" in ver or any(ch.isspace() for ch in ver):
        return ""
    ver = normalize_pinned_version(ver)
    if not ver or not any(ch.isdigit() for ch in ver):
        return ""
    return ver


def _is_gradle_dev_config(cfg: str) -> bool:
    return "test" in cfg.lower()


def parse_gradle_script(
    content: str,
    source_path: str = "",
    *,
    is_kotlin: bool | None = None,
) -> list[ExtractedPackage]:
    """Parse direct Maven coordinates from a Gradle build script (build.gradle / build.gradle.kts).

    Comment-aware (ignores ``//`` and ``/* ... */`` including nested Kotlin block comments)
    and supports both Groovy and Kotlin DSL string and map/named-argument dependency notations
    with ``ext`` / ``val`` / ``def`` / ``extra[...]`` variable interpolation.
    """
    if not content:
        return []
    kotlin_mode = source_path.lower().endswith(".kts") if is_kotlin is None else is_kotlin
    text = _strip_gradle_comments(content, is_kotlin=kotlin_mode)
    props = _extract_gradle_props(text)

    by_identity: dict[tuple[str, str, str], ExtractedPackage] = {}
    order: list[tuple[str, str, str]] = []

    def record(cfg: str, raw_group: str, raw_name: str, raw_ver: str) -> None:
        group = _resolve_gradle_props(raw_group, props)
        name = _resolve_gradle_props(raw_name, props)
        ver = _clean_gradle_version(raw_ver, props)
        if not group or not name or not ver:
            return
        if "$" in group or "$" in name or any(ch.isspace() for ch in group + name):
            return
        pkg = ExtractedPackage(
            ecosystem="Maven",
            name=f"{group}:{name}",
            version=ver,
            source_path=source_path,
            is_dev=_is_gradle_dev_config(cfg),
        )
        existing = by_identity.get(pkg.identity)
        if existing is None:
            by_identity[pkg.identity] = pkg
            order.append(pkg.identity)
        elif existing.is_dev and not pkg.is_dev:
            by_identity[pkg.identity] = pkg

    # 1. String notation: implementation("group:name:version") / implementation 'group:name:version'
    for match in _GRADLE_STRING_DEP_RE.finditer(text):
        coord = match.group("coord").strip()
        if any(ch.isspace() for ch in coord):
            continue
        parts = coord.split(":")
        if len(parts) < 3:
            continue
        record(match.group("cfg"), parts[0], parts[1], parts[2])

    # 2. Parenthesized map / named-arg notation (Groovy & Kotlin DSL)
    for match in _GRADLE_PAREN_MAP_DEP_RE.finditer(text):
        body = match.group("body")
        fields = {kv.group("key"): kv.group("val") for kv in _GRADLE_MAP_KV_RE.finditer(body)}
        if "group" in fields and "name" in fields and "version" in fields:
            record(match.group("cfg"), fields["group"], fields["name"], fields["version"])

    # 3. Unparenthesized Groovy map notation: implementation group: 'g', name: 'a', version: 'v'
    for match in _GRADLE_GROOVY_MAP_DEP_RE.finditer(text):
        body = match.group("body")
        if "(" in body:
            continue
        fields = {kv.group("key"): kv.group("val") for kv in _GRADLE_MAP_KV_RE.finditer(body)}
        if "group" in fields and "name" in fields and "version" in fields:
            record(match.group("cfg"), fields["group"], fields["name"], fields["version"])

    return [by_identity[ident] for ident in order]
