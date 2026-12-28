"""Go ecosystem manifest/lockfile parser (Go)."""

from __future__ import annotations

from py_osv_scanner.models import ExtractedPackage


def _strip_go_comment(line: str) -> str:
    idx = line.find("//")
    if idx != -1:
        return line[:idx]
    return line


def _unquote(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "`"):
        return token[1:-1]
    return token


def _strip_v_prefix(version: str) -> str:
    if version.startswith("v") and len(version) > 1 and version[1].isdigit():
        return version[1:]
    return version


def _extract_go_version(raw: str) -> str:
    ver = _unquote(raw).strip()
    if ver.startswith("go") and len(ver) > 2 and ver[2].isdigit():
        ver = ver[2:]
    ver = _strip_v_prefix(ver)
    return ver if ver and ver[0].isdigit() else ""


def _extract_toolchain_version(raw: str) -> str:
    tok = _unquote(raw).strip()
    if tok.startswith("go") and len(tok) > 2 and tok[2].isdigit():
        return tok[2:]
    return ""


def _normalize_go_stdlib_version(version: str) -> str:
    """Normalize 2-part Go versions (e.g. ``1.23`` -> ``1.23.99``) to match osv-scanner."""
    if version.count(".") == 1:
        return f"{version}.99"
    return version


def parse_go_mod(
    content: str,
    source_path: str = "",
    *,
    scan_go_mod_version: bool = False,
) -> list[ExtractedPackage]:
    """Parse a go.mod file including require, replace, and opt-in stdlib directives."""
    requires: list[tuple[str, str]] = []
    replaces_exact: dict[tuple[str, str], tuple[str, str]] = {}
    replaces_any: dict[str, tuple[str, str]] = {}
    go_version = ""
    toolchain_version = ""

    block: str | None = None

    def record_require(tokens: list[str]) -> None:
        if len(tokens) >= 2:
            mod = _unquote(tokens[0])
            ver = _unquote(tokens[1])
            requires.append((mod, ver))

    def record_replace(tokens: list[str]) -> None:
        if "=>" not in tokens:
            return
        arrow = tokens.index("=>")
        left = tokens[:arrow]
        right = tokens[arrow + 1 :]
        if not left or not right:
            return
        old_mod = _unquote(left[0])
        old_ver = _unquote(left[1]) if len(left) >= 2 else None
        new_mod = _unquote(right[0])
        new_ver = _unquote(right[1]) if len(right) >= 2 else ""
        if old_ver is not None:
            replaces_exact[(old_mod, old_ver)] = (new_mod, new_ver)
        else:
            replaces_any[old_mod] = (new_mod, new_ver)

    for raw_line in content.splitlines():
        line = _strip_go_comment(raw_line).strip()
        if not line:
            continue

        if block is not None:
            if line == ")":
                block = None
                continue
            if line.endswith(")"):
                inner = line[:-1].strip()
                if inner:
                    tokens = inner.split()
                    if block == "require":
                        record_require(tokens)
                    elif block == "replace":
                        record_replace(tokens)
                block = None
                continue
            tokens = line.split()
            if block == "require":
                record_require(tokens)
            elif block == "replace":
                record_replace(tokens)
            continue

        tokens = line.split()
        directive = tokens[0]
        if directive == "go" and len(tokens) >= 2:
            extracted = _extract_go_version(tokens[1])
            if extracted:
                go_version = extracted
        elif directive == "toolchain" and len(tokens) >= 2:
            extracted = _extract_toolchain_version(tokens[1])
            if extracted:
                toolchain_version = extracted
        elif directive in ("require", "replace"):
            rest = tokens[1:]
            if rest and rest[0] == "(":
                block = directive
                if len(rest) > 1 and rest[-1] == ")":
                    inner_tokens = rest[1:-1]
                    if directive == "require":
                        record_require(inner_tokens)
                    else:
                        record_replace(inner_tokens)
                    block = None
            elif directive == "require":
                record_require(rest)
            else:
                record_replace(rest)

    seen: set[tuple[str, str, str]] = set()
    packages: list[ExtractedPackage] = []
    for mod, ver in requires:
        if (mod, ver) in replaces_exact:
            final_mod, final_ver = replaces_exact[(mod, ver)]
        elif mod in replaces_any:
            final_mod, final_ver = replaces_any[mod]
        else:
            final_mod, final_ver = mod, ver

        pkg = ExtractedPackage(
            ecosystem="Go",
            name=final_mod,
            version=_strip_v_prefix(final_ver),
            source_path=source_path,
        )
        if pkg.identity not in seen:
            seen.add(pkg.identity)
            packages.append(pkg)

    if scan_go_mod_version:
        stdlib_version = toolchain_version or go_version
        if stdlib_version:
            stdlib_pkg = ExtractedPackage(
                ecosystem="Go",
                name="stdlib",
                version=_normalize_go_stdlib_version(stdlib_version),
                source_path=source_path,
            )
            if stdlib_pkg.identity not in seen:
                seen.add(stdlib_pkg.identity)
                packages.append(stdlib_pkg)

    return packages


def parse_go_sum(content: str, source_path: str = "") -> list[ExtractedPackage]:
    """Standalone go.sum files are not extracted by osv-scanner 2.7.0 (go.mod is authoritative)."""
    _ = (content, source_path)
    return []
