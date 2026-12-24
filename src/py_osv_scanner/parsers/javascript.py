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
    seen: set[tuple[str, str, str]] = set()
    result: list[ExtractedPackage] = []
    for pkg in packages:
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            result.append(pkg)
    return result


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

            raw_name = meta.get("name")
            if isinstance(raw_name, str) and raw_name.strip():
                name = raw_name.strip()
            elif "node_modules/" in pkg_path:
                name = pkg_path.rsplit("node_modules/", 1)[-1]
            else:
                name = pkg_path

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


def parse_pnpm_lock_yaml(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Parse pnpm-lock.yaml (lockfile versions 5, 6, and 9) with zero dependencies."""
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
                packages.append(
                    ExtractedPackage(
                        ecosystem="npm",
                        name=current_name,
                        version=current_version,
                        source_path=source_path,
                        is_dev=current_dev,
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
        packages.append(
            ExtractedPackage(
                ecosystem="npm",
                name=name,
                version=version,
                source_path=source_path,
            )
        )
    return _dedupe(packages)
