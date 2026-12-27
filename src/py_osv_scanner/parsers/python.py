"""Python ecosystem lockfile and manifest parsers (PyPI).

Supports:
- uv.lock
- poetry.lock
- pdm.lock
- Pipfile.lock
- requirements.txt / requirements*.txt
- pyproject.toml (PEP 621 & Poetry)
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import deque
from pathlib import Path
from typing import Any

from py_osv_scanner.models import ExtractedPackage

_PYPI_NORM_RE = re.compile(r"[-_.]+")
_REQ_SPEC_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[(?P<extras>[^\]]*)\])?"
    r"\s*(?P<spec>.*)$"
)
_SINGLE_OP_RE = re.compile(r"^(===|==|>=|<=|~=|!=|>|<)\s*([^\s,;]+)\s*$")
_POETRY_VER_RE = re.compile(r"^(?:===|==|>=|<=|~=|[\^~])?\s*(\d+(?:\.\d+)*(?:[A-Za-z0-9._+-]*)?)$")
_DEV_GROUP_TOKEN_RE = re.compile(
    r"^(?:dev|devel|development|tests?|testing|docs?|documentation|linters?|lint|typing|typecheck|types|ci|bench(?:marks?)?|quality|checks?|style|format|qa)$"
)
_INCLUDE_RE = re.compile(r"^(?:-r|--requirement)(?:=|\s+)(.+)$")
_SKIP_OPTION_PREFIXES = (
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "-f",
    "--find-links",
    "-i",
    "--index-url",
    "--extra-index-url",
    "--no-index",
    "--trusted-host",
    "--only-binary",
    "--no-binary",
    "--prefer-binary",
    "--require-hashes",
    "--pre",
    "--use-feature",
    "--no-deps",
)
_URL_PREFIXES = (
    "http://",
    "https://",
    "git+",
    "hg+",
    "svn+",
    "bzr+",
    "file:",
    "./",
    "../",
    "/",
)
_INLINE_OPT_RE = re.compile(
    r"\s+(?:--hash|--global-option|--install-option|--config-settings)(?:=|\s+)\S+"
)
_MAX_INCLUDE_DEPTH = 16


def normalize_pypi_name(name: str) -> str:
    """Normalize a PyPI package name per PEP 503."""
    return _PYPI_NORM_RE.sub("-", name.strip()).lower()


def _is_dev_group_name(group_name: str) -> bool:
    tokens = [t for t in re.split(r"[-_.\s]+", group_name.strip().lower()) if t]
    return bool(tokens) and all(_DEV_GROUP_TOKEN_RE.match(tok) for tok in tokens)


def _dedupe(packages: list[ExtractedPackage]) -> list[ExtractedPackage]:
    by_identity: dict[tuple[str, str, str], ExtractedPackage] = {}
    order: list[tuple[str, str, str]] = []
    for pkg in packages:
        existing = by_identity.get(pkg.identity)
        if existing is None:
            by_identity[pkg.identity] = pkg
            order.append(pkg.identity)
        elif existing.is_dev and not pkg.is_dev:
            by_identity[pkg.identity] = pkg
    return [by_identity[ident] for ident in order]


def _extract_uv_dep_names(items: Any) -> set[str]:
    names: set[str] = set()
    if not isinstance(items, list):
        return names
    for item in items:
        if isinstance(item, dict):
            raw = item.get("name")
            if isinstance(raw, str) and raw.strip():
                names.add(normalize_pypi_name(raw))
    return names


def _bfs_reachable(seeds: set[str], adjacency: dict[str, set[str]]) -> set[str]:
    visited: set[str] = set(seeds)
    queue: deque[str] = deque(seeds)
    while queue:
        current = queue.popleft()
        for nxt in adjacency.get(current, ()):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return visited


def _compute_uv_dev_packages(data: dict[str, Any]) -> set[str]:
    raw_packages = data.get("package")
    if not isinstance(raw_packages, list):
        return set()

    manifest = data.get("manifest")
    manifest_members: set[str] = set()
    if isinstance(manifest, dict) and isinstance(manifest.get("members"), list):
        manifest_members = {
            normalize_pypi_name(str(m)) for m in manifest["members"] if isinstance(m, str)
        }

    adjacency: dict[str, set[str]] = {}
    root_names: set[str] = set()
    prod_seeds: set[str] = set()
    dev_seeds: set[str] = set()

    for entry in raw_packages:
        if not isinstance(entry, dict):
            continue
        raw_name = entry.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        norm_name = normalize_pypi_name(raw_name)
        dep_names = _extract_uv_dep_names(entry.get("dependencies"))
        opt_deps = entry.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group_name, opt_list in opt_deps.items():
                if not _is_dev_group_name(str(group_name)):
                    dep_names |= _extract_uv_dep_names(opt_list)
        adjacency.setdefault(norm_name, set()).update(dep_names)

        source = entry.get("source")
        is_root = norm_name in manifest_members or (
            isinstance(source, dict) and ("virtual" in source or "editable" in source)
        )
        if not is_root:
            continue
        root_names.add(norm_name)
        prod_seeds |= _extract_uv_dep_names(entry.get("dependencies"))
        if isinstance(opt_deps, dict):
            for group_name, opt_list in opt_deps.items():
                if _is_dev_group_name(str(group_name)):
                    dev_seeds |= _extract_uv_dep_names(opt_list)
                else:
                    prod_seeds |= _extract_uv_dep_names(opt_list)
        dev_deps = entry.get("dev-dependencies")
        if isinstance(dev_deps, dict):
            for group_list in dev_deps.values():
                dev_seeds |= _extract_uv_dep_names(group_list)
        metadata = entry.get("metadata")
        if isinstance(metadata, dict):
            req_dev = metadata.get("requires-dev")
            if isinstance(req_dev, dict):
                for group_list in req_dev.values():
                    dev_seeds |= _extract_uv_dep_names(group_list)

    if not dev_seeds:
        return set()

    prod_reachable = _bfs_reachable(prod_seeds, adjacency)
    dev_reachable = _bfs_reachable(dev_seeds, adjacency)
    return (dev_reachable - prod_reachable) - root_names


def parse_uv_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a uv.lock file, populating ``is_dev`` from workspace dev-dependencies."""
    data = tomllib.loads(content)
    dev_names = _compute_uv_dev_packages(data)
    packages: list[ExtractedPackage] = []
    for entry in data.get("package", []):
        if not isinstance(entry, dict):
            continue
        source = entry.get("source")
        if isinstance(source, dict) and ("virtual" in source or "editable" in source):
            continue
        raw_name = entry.get("name")
        raw_version = entry.get("version")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        norm_name = normalize_pypi_name(raw_name)
        version = raw_version.strip() if isinstance(raw_version, str) else ""
        packages.append(
            ExtractedPackage(
                ecosystem="PyPI",
                name=norm_name,
                version=version,
                source_path=source_path,
                is_dev=(norm_name in dev_names),
            )
        )
    return _dedupe(packages)


def parse_poetry_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a poetry.lock file."""
    data = tomllib.loads(content)
    packages: list[ExtractedPackage] = []
    for entry in data.get("package", []):
        if not isinstance(entry, dict):
            continue
        raw_name = entry.get("name")
        raw_version = entry.get("version")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        if not isinstance(raw_version, str) or not raw_version.strip():
            continue
        category = entry.get("category")
        groups = entry.get("groups")
        is_dev = category == "dev" or (
            isinstance(groups, list) and bool(groups) and all(g != "main" for g in groups)
        )
        packages.append(
            ExtractedPackage(
                ecosystem="PyPI",
                name=normalize_pypi_name(raw_name),
                version=raw_version.strip(),
                source_path=source_path,
                is_dev=is_dev,
            )
        )
    return _dedupe(packages)


def parse_pdm_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a pdm.lock file."""
    data = tomllib.loads(content)
    packages: list[ExtractedPackage] = []
    for entry in data.get("package", []):
        if not isinstance(entry, dict):
            continue
        raw_name = entry.get("name")
        raw_version = entry.get("version")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        if not isinstance(raw_version, str) or not raw_version.strip():
            continue
        groups = entry.get("groups")
        is_dev = (
            isinstance(groups, list) and bool(groups) and all(g != "default" for g in groups)
        )
        packages.append(
            ExtractedPackage(
                ecosystem="PyPI",
                name=normalize_pypi_name(raw_name),
                version=raw_version.strip(),
                source_path=source_path,
                is_dev=is_dev,
            )
        )
    return _dedupe(packages)


def parse_pipfile_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a Pipfile.lock JSON file."""
    data = json.loads(content)
    if not isinstance(data, dict):
        return []
    packages: list[ExtractedPackage] = []
    for section, is_dev in (("default", False), ("develop", True)):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for raw_name, meta in entries.items():
            if not isinstance(raw_name, str) or not isinstance(meta, dict):
                continue
            raw_version = meta.get("version")
            if not isinstance(raw_version, str) or not raw_version.startswith("=="):
                continue
            version = raw_version[2:].strip()
            if not version or version == "*":
                continue
            packages.append(
                ExtractedPackage(
                    ecosystem="PyPI",
                    name=normalize_pypi_name(raw_name),
                    version=version,
                    source_path=source_path,
                    is_dev=is_dev,
                )
            )
    return _dedupe(packages)


def _join_continued_lines(content: str) -> list[str]:
    """Join backslash-continued lines in requirements.txt."""
    logical_lines: list[str] = []
    buffer: list[str] = []
    for raw_line in content.splitlines():
        stripped_right = raw_line.rstrip()
        if stripped_right.endswith("\\"):
            buffer.append(stripped_right[:-1])
        else:
            buffer.append(raw_line)
            logical_lines.append("".join(buffer))
            buffer.clear()
    if buffer:
        logical_lines.append("".join(buffer))
    return logical_lines


def _strip_comment(line: str) -> str:
    """Strip inline # comments outside quoted strings."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _parse_pep508_requirement(
    raw_req: str,
    source_path: str,
    *,
    is_dev: bool = False,
) -> ExtractedPackage | None:
    line = raw_req.split(";", 1)[0].strip()
    if not line or " @ " in line:
        return None
    match = _REQ_SPEC_RE.match(line)
    if not match:
        return None
    name = normalize_pypi_name(match.group("name"))
    spec = match.group("spec").strip()
    if not spec or "," in spec:
        return ExtractedPackage(
            ecosystem="PyPI",
            name=name,
            version="",
            source_path=source_path,
            is_dev=is_dev,
        )
    op_match = _SINGLE_OP_RE.match(spec)
    if not op_match:
        return None
    op, raw_ver = op_match.group(1), op_match.group(2)
    if op == ">":
        # Matches osv-scanner / osv-scalibr behavior: strict '>' specifiers are skipped
        return None
    version = raw_ver if op in ("==", "===", ">=", "<=", "~=") and "*" not in raw_ver else ""
    return ExtractedPackage(
        ecosystem="PyPI",
        name=name,
        version=version,
        source_path=source_path,
        is_dev=is_dev,
    )


def _parse_poetry_version(spec: Any) -> str | None:
    if isinstance(spec, str):
        cleaned = spec.strip()
        if not cleaned or cleaned == "*" or "," in cleaned:
            return ""
        match = _POETRY_VER_RE.match(cleaned)
        if not match:
            return ""
        ver = match.group(1)
        return "" if "*" in ver else ver
    if isinstance(spec, dict):
        if isinstance(spec.get("version"), str):
            return _parse_poetry_version(spec["version"])
        if any(k in spec for k in ("path", "git", "url")):
            return None
        return ""
    if isinstance(spec, list):
        for item in spec:
            parsed = _parse_poetry_version(item)
            if parsed is not None:
                return parsed
    return None


def parse_pyproject_toml(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a pyproject.toml manifest (PEP 621, PEP 735 dependency-groups, and Poetry)."""
    data = tomllib.loads(content)

    packages: list[ExtractedPackage] = []

    project = data.get("project")
    if isinstance(project, dict):
        raw_deps = project.get("dependencies")
        if isinstance(raw_deps, list):
            for item in raw_deps:
                if isinstance(item, str):
                    pkg = _parse_pep508_requirement(item, source_path, is_dev=False)
                    if pkg is not None:
                        packages.append(pkg)

        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group_name, items in opt_deps.items():
                if not isinstance(items, list):
                    continue
                is_dev = _is_dev_group_name(str(group_name))
                for item in items:
                    if isinstance(item, str):
                        pkg = _parse_pep508_requirement(item, source_path, is_dev=is_dev)
                        if pkg is not None:
                            packages.append(pkg)

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for items in dep_groups.values():
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, str):
                    pkg = _parse_pep508_requirement(item, source_path, is_dev=True)
                    if pkg is not None:
                        packages.append(pkg)

    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        poetry_sections: list[tuple[Any, bool]] = [
            (poetry.get("dependencies"), False),
            (poetry.get("dev-dependencies"), True),
        ]
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for group_name, group_cfg in groups.items():
                if isinstance(group_cfg, dict):
                    poetry_sections.append(
                        (group_cfg.get("dependencies"), str(group_name).lower() != "main")
                    )
        for sec, is_dev in poetry_sections:
            if not isinstance(sec, dict):
                continue
            for raw_name, spec in sec.items():
                norm_name = normalize_pypi_name(str(raw_name))
                if not norm_name or norm_name == "python":
                    continue
                version = _parse_poetry_version(spec)
                if version is None:
                    continue
                packages.append(
                    ExtractedPackage(
                        ecosystem="PyPI",
                        name=norm_name,
                        version=version,
                        source_path=source_path,
                        is_dev=is_dev,
                    )
                )

    return _dedupe(packages)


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


def parse_requirements_txt(
    content: str,
    source_path: str = "",
    *,
    base_dir: Path | None = None,
    scan_root: Path | None = None,
    _visited: set[Path] | None = None,
    _depth: int = 0,
) -> list[ExtractedPackage]:
    """Parse a requirements.txt (or requirements*.txt) file with -r includes."""
    visited = _visited if _visited is not None else set()
    if source_path and base_dir is None:
        candidate = Path(source_path)
        if candidate.parent != Path(""):
            base_dir = candidate.parent

    packages: list[ExtractedPackage] = []
    for raw_line in _join_continued_lines(content):
        line = _strip_comment(raw_line).strip()
        if not line:
            continue

        include_match = _INCLUDE_RE.match(line)
        if include_match:
            if base_dir is not None and _depth < _MAX_INCLUDE_DEPTH:
                rel_target = include_match.group(1).strip().strip("\"'")
                inc_path = _safe_resolve(base_dir / rel_target)
                if (
                    inc_path is not None
                    and inc_path not in visited
                    and _is_within_root(inc_path, scan_root)
                    and inc_path.is_file()
                ):
                    visited.add(inc_path)
                    try:
                        inc_content = inc_path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    packages.extend(
                        parse_requirements_txt(
                            inc_content,
                            source_path=source_path,
                            base_dir=inc_path.parent,
                            scan_root=scan_root,
                            _visited=visited,
                            _depth=_depth + 1,
                        )
                    )
            continue

        if any(
            line == prefix or line.startswith(prefix + " ") or line.startswith(prefix + "=")
            for prefix in _SKIP_OPTION_PREFIXES
        ):
            continue
        if line.startswith("-") or line.startswith(_URL_PREFIXES):
            continue

        # Remove inline pip options like --hash=sha256:...
        line = _INLINE_OPT_RE.sub("", line).strip()
        pkg = _parse_pep508_requirement(line, source_path, is_dev=False)
        if pkg is not None:
            packages.append(pkg)

    return _dedupe(packages)
