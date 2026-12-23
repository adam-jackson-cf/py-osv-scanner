"""Python ecosystem lockfile and manifest parsers (PyPI).

Supports:
- uv.lock
- poetry.lock
- pdm.lock
- Pipfile.lock
- requirements.txt / requirements*.txt
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from osv_py.models import ExtractedPackage

_PYPI_NORM_RE = re.compile(r"[-_.]+")
_REQ_SPEC_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[(?P<extras>[^\]]*)\])?"
    r"\s*(?P<spec>.*)$"
)
_SINGLE_OP_RE = re.compile(r"^(===|==|>=|<=|~=|!=|>|<)\s*([^\s,;]+)\s*$")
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


def _dedupe(packages: list[ExtractedPackage]) -> list[ExtractedPackage]:
    seen: set[tuple[str, str, str]] = set()
    result: list[ExtractedPackage] = []
    for pkg in packages:
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            result.append(pkg)
    return result


def parse_uv_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a uv.lock file."""
    data = tomllib.loads(content)
    packages: list[ExtractedPackage] = []
    for entry in data.get("package", []):
        if not isinstance(entry, dict):
            continue
        source = entry.get("source")
        if isinstance(source, dict) and "virtual" in source:
            continue
        raw_name = entry.get("name")
        raw_version = entry.get("version")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        if not isinstance(raw_version, str) or not raw_version.strip():
            continue
        packages.append(
            ExtractedPackage(
                ecosystem="PyPI",
                name=normalize_pypi_name(raw_name),
                version=raw_version.strip(),
                source_path=source_path,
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


def parse_requirements_txt(
    content: str,
    source_path: str = "",
    *,
    base_dir: Path | None = None,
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
                inc_path = (base_dir / rel_target).resolve()
                if inc_path not in visited and inc_path.is_file():
                    visited.add(inc_path)
                    inc_content = inc_path.read_text(encoding="utf-8", errors="replace")
                    packages.extend(
                        parse_requirements_txt(
                            inc_content,
                            source_path=source_path,
                            base_dir=inc_path.parent,
                            _visited=visited,
                            _depth=_depth + 1,
                        )
                    )
            continue

        if any(line == prefix or line.startswith(prefix + " ") or line.startswith(prefix + "=") for prefix in _SKIP_OPTION_PREFIXES):
            continue
        if line.startswith("-") or line.startswith(_URL_PREFIXES):
            continue

        # Remove inline pip options like --hash=sha256:...
        line = _INLINE_OPT_RE.sub("", line).strip()
        # Strip environment marker (; ...)
        line = line.split(";", 1)[0].strip()
        if not line or " @ " in line:
            continue

        match = _REQ_SPEC_RE.match(line)
        if not match:
            continue
        name = normalize_pypi_name(match.group("name"))
        spec = match.group("spec").strip()

        if not spec:
            packages.append(
                ExtractedPackage(
                    ecosystem="PyPI",
                    name=name,
                    version="",
                    source_path=source_path,
                )
            )
            continue

        # Comma-separated compound specifiers (e.g. >=1.0,<2.0) -> empty version
        if "," in spec:
            packages.append(
                ExtractedPackage(
                    ecosystem="PyPI",
                    name=name,
                    version="",
                    source_path=source_path,
                )
            )
            continue

        op_match = _SINGLE_OP_RE.match(spec)
        if not op_match:
            continue
        op, raw_ver = op_match.group(1), op_match.group(2)
        if op == ">":
            # Matches osv-scanner / osv-scalibr behavior: strict '>' specifiers are skipped
            continue
        version = raw_ver if op in ("==", "===", ">=", "<=", "~=") and "*" not in raw_ver else ""

        packages.append(
            ExtractedPackage(
                ecosystem="PyPI",
                name=name,
                version=version,
                source_path=source_path,
            )
        )

    return _dedupe(packages)
