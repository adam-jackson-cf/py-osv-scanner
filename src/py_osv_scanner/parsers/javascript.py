"""JavaScript / TypeScript ecosystem lockfile parsers (npm).

Supports:
- package-lock.json (v1, v2, v3)
- yarn.lock (v1 classic and Berry v2+/v4+)
- pnpm-lock.yaml (v5, v6, v9)
- bun.lock (JSONC text lockfile)
"""

from __future__ import annotations

import json
import re
from collections import deque
from typing import Any
from urllib.parse import unquote

from py_osv_scanner.models import ExtractedPackage

_NON_REGISTRY_PREFIXES = (
    "file:",
    "link:",
    "git+",
    "git://",
    "http://",
    "https://",
    "github:",
    "workspace:",
)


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


def _parse_npm_alias(raw_version: str) -> tuple[str | None, str]:
    """Parse an npm: alias like 'npm:lodash@4.17.21' or 'npm:@scope/pkg@1.2.3'."""
    body = raw_version[4:]
    at_idx = body.rfind("@")
    if at_idx > 0:
        return body[:at_idx], body[at_idx + 1 :]
    return body or None, ""


def _walk_v1_dependencies(
    deps: dict[str, Any],
    source_path: str,
    out: list[ExtractedPackage],
) -> None:
    for dep_name, meta in deps.items():
        if not isinstance(dep_name, str) or not isinstance(meta, dict):
            continue
        raw_version = str(meta.get("version") or "").strip()
        is_dev = bool(meta.get("dev", False))
        name = dep_name
        version = raw_version
        if raw_version.startswith("npm:"):
            alias_name, alias_version = _parse_npm_alias(raw_version)
            if alias_name:
                name = alias_name
            version = alias_version
        elif raw_version.startswith(_NON_REGISTRY_PREFIXES):
            version = ""

        out.append(
            ExtractedPackage(
                ecosystem="npm",
                name=name,
                version=version,
                source_path=source_path,
                is_dev=is_dev,
            )
        )
        nested = meta.get("dependencies")
        if isinstance(nested, dict):
            _walk_v1_dependencies(nested, source_path, out)


def parse_package_lock_json(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse package-lock.json (lockfileVersion 1, 2, or 3)."""
    data = json.loads(content)
    if not isinstance(data, dict):
        return []

    packages_map = data.get("packages")
    out: list[ExtractedPackage] = []
    if isinstance(packages_map, dict) and packages_map:
        for pkg_path, meta in packages_map.items():
            if not isinstance(pkg_path, str) or pkg_path == "" or not isinstance(meta, dict):
                continue
            if meta.get("link") is True:
                continue
            if not pkg_path.startswith("node_modules/") and "/node_modules/" not in pkg_path:
                continue

            raw_name = meta.get("name")
            if isinstance(raw_name, str) and raw_name.strip():
                name = raw_name.strip()
            else:
                name = pkg_path.rsplit("node_modules/", 1)[-1]

            if not name:
                continue
            version = str(meta.get("version") or "").strip()
            is_dev = bool(meta.get("dev", False) or meta.get("devOptional", False))
            out.append(
                ExtractedPackage(
                    ecosystem="npm",
                    name=name,
                    version=version,
                    source_path=source_path,
                    is_dev=is_dev,
                )
            )
        return _dedupe(out)

    deps = data.get("dependencies")
    if isinstance(deps, dict):
        _walk_v1_dependencies(deps, source_path, out)
    return _dedupe(out)


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _split_yarn_descriptors(header: str) -> list[str]:
    """Split a Yarn lockfile header line into individual descriptors."""
    header = header.rstrip(":").strip()
    # Berry often quotes the entire comma-separated descriptor string
    if (
        len(header) >= 2
        and header[0] == header[-1]
        and header[0] in ("'", '"')
        and header.count(header[0]) == 2
    ):
        header = header[1:-1]

    descriptors: list[str] = []
    buf: list[str] = []
    quote_char: str | None = None
    for ch in header:
        if quote_char is not None:
            if ch == quote_char:
                quote_char = None
            else:
                buf.append(ch)
        elif ch in ("'", '"'):
            quote_char = ch
        elif ch == ",":
            item = "".join(buf).strip()
            if item:
                descriptors.append(item)
            buf.clear()
        else:
            buf.append(ch)
    item = "".join(buf).strip()
    if item:
        descriptors.append(item)
    return descriptors


def _extract_yarn_v1_name(descriptor: str) -> str:
    """Extract canonical package name from a Yarn v1 descriptor."""
    # Alias form: my-alias@npm:real-dep@^1.0.0 or @s/a@npm:@s/b@^1.0.0
    npm_idx = descriptor.find("@npm:")
    if npm_idx > 0:
        rest = descriptor[npm_idx + 5 :]
        at_idx = rest.find("@", 1) if rest.startswith("@") else rest.find("@")
        return rest[:at_idx] if at_idx > 0 else rest
    at_idx = descriptor.rfind("@")
    if at_idx > 0:
        return descriptor[:at_idx]
    return descriptor


def _extract_yarn_berry_name(resolution: str, descriptors: list[str]) -> str | None:
    """Extract canonical npm package name from a Yarn Berry resolution/descriptor."""
    target = _strip_quotes(resolution) if resolution else (descriptors[0] if descriptors else "")
    if not target:
        return None
    if "@workspace:" in target:
        return None
    if "@patch:" in target:
        # e.g. patched-pkg@patch:patched-pkg@npm%3A2.0.0#...
        patch_body = target.split("@patch:", 1)[1].split("#", 1)[0]
        decoded = unquote(patch_body)
        if "@npm:" in decoded:
            return decoded.split("@npm:", 1)[0]
        return target.split("@patch:", 1)[0]
    if "@npm:" in target:
        return target.split("@npm:", 1)[0]
    # Generic protocol: pkg@protocol:ref
    proto_match = re.match(r"^(@?[^@]+)@[a-zA-Z0-9+.-]+:", target)
    if proto_match:
        return proto_match.group(1)
    at_idx = target.rfind("@")
    if at_idx > 0:
        return target[:at_idx]
    return target


def _is_yarn_berry(content: str) -> bool:
    for line in content.splitlines()[:80]:
        stripped = line.strip()
        if stripped == "__metadata:" or stripped.startswith("resolution:"):
            return True
    return False


def parse_yarn_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse yarn.lock (both Yarn v1 classic and Yarn Berry v2+/v4+)."""
    is_berry = _is_yarn_berry(content)
    packages: list[ExtractedPackage] = []

    current_header: str | None = None
    current_version: str | None = None
    current_resolution: str | None = None

    def flush() -> None:
        nonlocal current_header, current_version, current_resolution
        if not current_header:
            return
        if current_header.strip().rstrip(":") == "__metadata":
            current_header = current_version = current_resolution = None
            return
        descriptors = _split_yarn_descriptors(current_header)
        if is_berry:
            if current_version and current_version != "0.0.0-use.local":
                name = _extract_yarn_berry_name(current_resolution or "", descriptors)
                if name:
                    packages.append(
                        ExtractedPackage(
                            ecosystem="npm",
                            name=name,
                            version=current_version,
                            source_path=source_path,
                        )
                    )
        else:
            if current_version and descriptors:
                name = _extract_yarn_v1_name(descriptors[0])
                if name:
                    packages.append(
                        ExtractedPackage(
                            ecosystem="npm",
                            name=name,
                            version=current_version,
                            source_path=source_path,
                        )
                    )
        current_header = current_version = current_resolution = None

    for raw_line in content.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line[0].isspace():
            flush()
            if raw_line.rstrip().endswith(":"):
                current_header = raw_line.rstrip()
            continue
        if current_header is None:
            continue
        stripped = raw_line.strip()
        if is_berry:
            if stripped.startswith("version:"):
                current_version = _strip_quotes(stripped.split(":", 1)[1])
            elif stripped.startswith("resolution:"):
                current_resolution = _strip_quotes(stripped.split(":", 1)[1])
        else:
            if stripped.startswith("version "):
                current_version = _strip_quotes(stripped[len("version ") :])
            elif stripped.startswith("version:"):
                current_version = _strip_quotes(stripped.split(":", 1)[1])

    flush()
    return _dedupe(packages)


def _parse_pnpm_package_key(raw_key: str) -> tuple[str, str]:
    """Parse a pnpm-lock.yaml package key across v5, v6, and v9 formats."""
    key = _strip_quotes(raw_key.rstrip(":").strip())
    if key.startswith("/"):
        key = key[1:]
    # Strip v6/v9 peer dependency suffix (...)
    paren_idx = key.find("(")
    if paren_idx != -1:
        key = key[:paren_idx]

    # Distinguish v5 slash-separated (name/ver or @scope/name/ver) from v6/v9 @-separated
    if key.startswith("@"):
        if key.count("/") >= 2:
            scope, pkg, rest = key.split("/", 2)
            return f"{scope}/{pkg}", rest.split("_", 1)[0]
        at_idx = key.rfind("@")
        if at_idx > 0:
            return key[:at_idx], key[at_idx + 1 :].split("_", 1)[0]
        return key, ""

    if "/" in key:
        name, rest = key.split("/", 1)
        return name, rest.split("_", 1)[0]

    at_idx = key.rfind("@")
    if at_idx > 0:
        return key[:at_idx], key[at_idx + 1 :].split("_", 1)[0]
    return key, ""


def _split_yaml_key_value(line: str) -> tuple[str, str] | None:
    """Split a simple YAML key: value line respecting quotes."""
    quote_char: str | None = None
    for idx, ch in enumerate(line):
        if quote_char is not None:
            if ch == quote_char:
                quote_char = None
        elif ch in ("'", '"'):
            quote_char = ch
        elif ch == ":" and (idx + 1 == len(line) or line[idx + 1].isspace()):
            return _strip_quotes(line[:idx]), line[idx + 1 :].strip()
    return None


def _extract_flow_mapping_value(flow_text: str, target_key: str) -> str:
    """Extract a single scalar field from a simple YAML flow mapping like {specifier: ^1.0, version: 1.0.0}."""
    inner = flow_text.strip()
    if not (inner.startswith("{") and inner.endswith("}")):
        return ""
    body = inner[1:-1]
    parts: list[str] = []
    buf: list[str] = []
    quote_char: str | None = None
    for ch in body:
        if quote_char is not None:
            if ch == quote_char:
                quote_char = None
            buf.append(ch)
        elif ch in ("'", '"'):
            quote_char = ch
            buf.append(ch)
        elif ch == ",":
            parts.append("".join(buf).strip())
            buf.clear()
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    for part in parts:
        kv = _split_yaml_key_value(part)
        if kv is not None and kv[0] == target_key:
            return _strip_quotes(kv[1])
    return ""


def _pnpm_snapshot_key(dep_name: str, raw_ver: str) -> str | None:
    """Convert a pnpm v9 (dep_name, version_spec) reference into a canonical snapshot node key."""
    ver = _strip_quotes(raw_ver).strip()
    if not ver or ver.startswith(_NON_REGISTRY_PREFIXES):
        return None
    if ver.startswith("/"):
        ver = ver[1:]
    base = ver.split("(", 1)[0]
    at_idx = base.find("@", 1) if base.startswith("@") else base.find("@")
    if at_idx > 0:
        return ver
    return f"{dep_name}@{ver}"


def _pnpm_bfs_reachable(
    seeds: set[str],
    adjacency: dict[str, set[str]],
) -> set[str]:
    visited: set[str] = set(seeds)
    queue: deque[str] = deque(seeds)
    while queue:
        current = queue.popleft()
        neighbors = adjacency.get(current)
        if neighbors is None and "(" in current:
            neighbors = adjacency.get(current.split("(", 1)[0])
        if not neighbors:
            continue
        for nxt in neighbors:
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return visited


def _parse_pnpm_v9_dev_keys(content: str) -> set[tuple[str, str]]:
    """Compute dev-only (name, version) keys from pnpm v9 importers + snapshots sections."""
    lockfile_major = 0
    has_snapshots = False

    section: str | None = None
    prod_seeds: set[str] = set()
    dev_seeds: set[str] = set()
    snapshots_adj: dict[str, set[str]] = {}

    # Importers state
    imp_indent: int | None = None
    imp_sec_indent: int | None = None
    imp_dep_indent: int | None = None
    current_imp_section: str | None = None
    current_imp_dep: str | None = None

    # Snapshots state
    snap_indent: int | None = None
    snap_sec_indent: int | None = None
    current_snap_key: str | None = None
    current_snap_section: str | None = None

    def record_importer_seed(dep_name: str, ver_val: str) -> None:
        if current_imp_section not in ("dependencies", "optionalDependencies", "devDependencies"):
            return
        snap_key = _pnpm_snapshot_key(dep_name, ver_val)
        if not snap_key:
            return
        if current_imp_section == "devDependencies":
            dev_seeds.add(snap_key)
        else:
            prod_seeds.add(snap_key)

    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            kv = _split_yaml_key_value(stripped)
            if kv is not None and kv[0] == "lockfileVersion":
                ver_str = _strip_quotes(kv[1]).split(".", 1)[0]
                if ver_str.isdigit():
                    lockfile_major = int(ver_str)
                section = None
                continue
            if stripped == "importers:" or stripped.startswith("importers: "):
                section = "importers"
                imp_indent = imp_sec_indent = imp_dep_indent = None
                current_imp_section = current_imp_dep = None
            elif stripped == "snapshots:" or stripped.startswith("snapshots: "):
                section = "snapshots"
                has_snapshots = True
                snap_indent = snap_sec_indent = None
                current_snap_key = current_snap_section = None
            else:
                section = None
            continue

        if section == "importers":
            if imp_indent is None:
                imp_indent = indent
            if indent == imp_indent:
                current_imp_section = None
                current_imp_dep = None
                imp_sec_indent = None
                imp_dep_indent = None
                continue
            if indent > imp_indent:
                if imp_sec_indent is None or indent <= imp_sec_indent:
                    imp_sec_indent = indent
                    imp_dep_indent = None
                    current_imp_dep = None
                    kv = _split_yaml_key_value(stripped)
                    if kv is not None and kv[0] in (
                        "dependencies",
                        "optionalDependencies",
                        "devDependencies",
                    ):
                        current_imp_section = kv[0]
                    else:
                        current_imp_section = None
                    continue
                if current_imp_section is None:
                    continue
                if imp_dep_indent is None or indent <= imp_dep_indent:
                    imp_dep_indent = indent
                    kv = _split_yaml_key_value(stripped)
                    if kv is None:
                        current_imp_dep = None
                        continue
                    dep_name, val = kv
                    current_imp_dep = dep_name
                    if val.startswith("{"):
                        inline_ver = _extract_flow_mapping_value(val, "version")
                        if inline_ver:
                            record_importer_seed(dep_name, inline_ver)
                            current_imp_dep = None
                    elif val and not val.startswith(("{", "[")):
                        record_importer_seed(dep_name, val)
                        current_imp_dep = None
                    continue
                if current_imp_dep is not None:
                    kv = _split_yaml_key_value(stripped)
                    if kv is not None and kv[0] == "version" and kv[1]:
                        record_importer_seed(current_imp_dep, kv[1])
            continue

        if section == "snapshots":
            if snap_indent is None:
                snap_indent = indent
            if indent == snap_indent:
                snap_sec_indent = None
                current_snap_section = None
                kv = _split_yaml_key_value(stripped)
                if kv is None:
                    current_snap_key = None
                    continue
                snap_key = kv[0].lstrip("/")
                current_snap_key = snap_key
                snapshots_adj.setdefault(snap_key, set())
                continue
            if current_snap_key is None:
                continue
            if snap_sec_indent is None or indent <= snap_sec_indent:
                snap_sec_indent = indent
                kv = _split_yaml_key_value(stripped)
                if kv is not None and kv[0] in ("dependencies", "optionalDependencies"):
                    current_snap_section = kv[0]
                else:
                    current_snap_section = None
                continue
            if current_snap_section is not None:
                kv = _split_yaml_key_value(stripped)
                if kv is not None and kv[1]:
                    child_key = _pnpm_snapshot_key(kv[0], kv[1])
                    if child_key:
                        snapshots_adj.setdefault(current_snap_key, set()).add(child_key)

    if not (has_snapshots or lockfile_major >= 9) or not dev_seeds:
        return set()

    prod_reachable = _pnpm_bfs_reachable(prod_seeds, snapshots_adj)
    dev_reachable = _pnpm_bfs_reachable(dev_seeds, snapshots_adj)
    prod_pkg_keys = {_parse_pnpm_package_key(node) for node in prod_reachable}
    dev_pkg_keys = {_parse_pnpm_package_key(node) for node in dev_reachable}
    return dev_pkg_keys - prod_pkg_keys


def parse_pnpm_lock_yaml(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse pnpm-lock.yaml (lockfile versions 5, 6, and 9) with zero dependencies."""
    v9_dev_keys = _parse_pnpm_v9_dev_keys(content)
    packages: list[ExtractedPackage] = []
    in_packages = False
    pkg_indent: int | None = None

    current_name: str | None = None
    current_version: str | None = None
    current_dev = False

    def flush() -> None:
        nonlocal current_name, current_version, current_dev
        if (
            current_name
            and current_version is not None
            and not current_version.startswith(("file:", "link:", "workspace:"))
        ):
            is_dev = current_dev or ((current_name, current_version) in v9_dev_keys)
            packages.append(
                ExtractedPackage(
                    ecosystem="npm",
                    name=current_name,
                    version=current_version,
                    source_path=source_path,
                    is_dev=is_dev,
                )
            )
        current_name = current_version = None
        current_dev = False

    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            if in_packages:
                flush()
            in_packages = stripped == "packages:" or stripped.startswith("packages: ")
            pkg_indent = None
            continue

        if not in_packages:
            continue

        if pkg_indent is None:
            pkg_indent = indent

        if indent == pkg_indent:
            flush()
            kv = _split_yaml_key_value(stripped)
            if kv is None:
                continue
            key_text, _val = kv
            # Skip file:/link: workspace entries in packages section
            if key_text.startswith(("file:", "link:", "/file:", "/link:")):
                continue
            name, version = _parse_pnpm_package_key(key_text)
            if name:
                current_name = name
                current_version = version
        elif indent == pkg_indent + 2 and current_name is not None:
            kv = _split_yaml_key_value(stripped)
            if kv is None:
                continue
            field_name, field_val = kv
            if field_name == "name" and field_val:
                current_name = _strip_quotes(field_val)
            elif field_name == "version" and field_val:
                current_version = _strip_quotes(field_val)
            elif field_name == "dev":
                current_dev = field_val.lower() == "true"

    if in_packages:
        flush()
    return _dedupe(packages)


def _strip_jsonc(content: str) -> str:
    """Strip // comments, /* */ comments, and trailing commas from JSONC text."""
    out: list[str] = []
    i = 0
    n = len(content)
    in_string = False
    while i < n:
        ch = content[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(content[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and content[i + 1] == "/":
            i += 2
            while i < n and content[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and content[i + 1] == "*":
            i += 2
            while i + 1 < n and not (content[i] == "*" and content[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1

    no_comments = "".join(out)
    # Remove trailing commas before } or ] outside strings
    cleaned: list[str] = []
    i = 0
    m = len(no_comments)
    in_string = False
    while i < m:
        ch = no_comments[i]
        if in_string:
            cleaned.append(ch)
            if ch == "\\" and i + 1 < m:
                cleaned.append(no_comments[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            cleaned.append(ch)
            i += 1
        elif ch == ",":
            j = i + 1
            while j < m and no_comments[j] in " \t\r\n":
                j += 1
            if j < m and no_comments[j] in "}]":
                i += 1
                continue
            cleaned.append(ch)
            i += 1
        else:
            cleaned.append(ch)
            i += 1
    return "".join(cleaned)


def parse_bun_lock(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse a Bun text lockfile (bun.lock, JSONC format)."""
    data = json.loads(_strip_jsonc(content))
    if not isinstance(data, dict):
        return []
    packages_map = data.get("packages")
    if not isinstance(packages_map, dict):
        return []

    packages: list[ExtractedPackage] = []
    for _key, entry in packages_map.items():
        if not isinstance(entry, list) or not entry or not isinstance(entry[0], str):
            continue
        spec = entry[0].strip()
        if not spec:
            continue
        at_idx = spec.find("@", 1) if spec.startswith("@") else spec.find("@")
        if at_idx <= 0:
            continue
        name = spec[:at_idx]
        version = spec[at_idx + 1 :]
        if not version or version.startswith(_NON_REGISTRY_PREFIXES):
            continue
        packages.append(
            ExtractedPackage(
                ecosystem="npm",
                name=name,
                version=version,
                source_path=source_path,
            )
        )
    return _dedupe(packages)
