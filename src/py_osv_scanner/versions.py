"""Ecosystem-aware version comparison for offline OSV range matching."""

from __future__ import annotations

import re
from functools import cmp_to_key
from typing import Any

_PEP440_RE = re.compile(
    r"^\s*v?"
    r"(?:(?P<epoch>\d+)!)?"
    r"(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>\d*))?"
    r"(?:(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d*)))?"
    r"(?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d*))?"
    r"(?:\+(?P<local>[a-zA-Z0-9._-]+))?\s*$",
    re.IGNORECASE,
)

_PEP440_PRE_RANK = {
    "a": 0,
    "alpha": 0,
    "b": 1,
    "beta": 1,
    "c": 2,
    "rc": 2,
    "pre": 2,
    "preview": 2,
}

_MAVEN_QUALIFIER_RANK = {
    "alpha": -5,
    "a": -5,
    "beta": -4,
    "b": -4,
    "milestone": -3,
    "m": -3,
    "rc": -2,
    "cr": -2,
    "snapshot": -1,
    "": 0,
    "ga": 0,
    "final": 0,
    "release": 0,
    "sp": 1,
}


_UNPINNED_VERSION_CHARS = frozenset("[](),*<>")


def normalize_pinned_version(raw: str) -> str:
    """Unwrap exact single-version brackets (``[13.0.3]`` -> ``13.0.3``) and reject ranges/wildcards."""
    ver = raw.strip()
    if not ver:
        return ""
    if ver.startswith("[") and ver.endswith("]") and "," not in ver:
        ver = ver[1:-1].strip()
    if not ver:
        return ""
    if any(ch in _UNPINNED_VERSION_CHARS for ch in ver):
        return ""
    if ver == "+" or ver.endswith("+") or ".+" in ver:
        return ""
    return ver


def _strip_leading_v(ver: str) -> str:
    s = ver.strip()
    if len(s) > 1 and s[0] in ("v", "V") and s[1].isdigit():
        return s[1:]
    return s


def _pep440_key(
    version: str,
) -> tuple[int, tuple[int, ...], int, int, int, int, int, int, int] | None:
    match = _PEP440_RE.match(version)
    if not match:
        return None
    epoch = int(match.group("epoch") or 0)
    release_parts = [int(p) for p in match.group("release").split(".")]
    while len(release_parts) > 1 and release_parts[-1] == 0:
        release_parts.pop()
    release = tuple(release_parts)

    pre_l = match.group("pre_l")
    post_n1 = match.group("post_n1")
    post_l = match.group("post_l")
    dev_l = match.group("dev_l")

    # PEP 440 ordering:
    # .devN < a/b/rc (.devN < a/b/rc < .postN) < final < .postN
    if pre_l is not None:
        pre_flag = 0
        pre_rank = _PEP440_PRE_RANK[pre_l.lower()]
        pre_num = int(match.group("pre_n") or 0)
    elif dev_l is not None and post_n1 is None and post_l is None:
        # Final dev release sorts before pre-releases of same release
        pre_flag = -1
        pre_rank = 0
        pre_num = 0
    else:
        pre_flag = 1
        pre_rank = 0
        pre_num = 0

    if post_n1 is not None or post_l is not None:
        post_flag = 1
        post_num = int(post_n1 or match.group("post_n2") or 0)
    else:
        post_flag = 0
        post_num = 0

    if dev_l is not None:
        dev_flag = 0
        dev_num = int(match.group("dev_n") or 0)
    else:
        dev_flag = 1
        dev_num = 0

    return (epoch, release, pre_flag, pre_rank, pre_num, post_flag, post_num, dev_flag, dev_num)


def _compare_pep440(a: str, b: str) -> int:
    ka = _pep440_key(a)
    kb = _pep440_key(b)
    if ka is not None and kb is not None:
        return (ka > kb) - (ka < kb)
    return _compare_semver(a, b)


def _semver_parts(version: str) -> tuple[tuple[int, ...], list[tuple[int, int | str]]]:
    cleaned = _strip_leading_v(version).split("+", 1)[0]
    if "-" in cleaned:
        core_str, pre_str = cleaned.split("-", 1)
    else:
        core_str, pre_str = cleaned, ""

    core_nums: list[int] = []
    for part in core_str.split("."):
        if part.isdigit():
            core_nums.append(int(part))
        else:
            digits = re.match(r"^(\d+)", part)
            core_nums.append(int(digits.group(1)) if digits else 0)
    while len(core_nums) < 3:
        core_nums.append(0)

    pre_tokens: list[tuple[int, int | str]] = []
    if pre_str:
        for tok in pre_str.split("."):
            if tok.isdigit():
                pre_tokens.append((0, int(tok)))
            else:
                pre_tokens.append((1, tok))
    return tuple(core_nums), pre_tokens


def _compare_semver(a: str, b: str) -> int:
    core_a, pre_a = _semver_parts(a)
    core_b, pre_b = _semver_parts(b)
    # Pad unequal core lengths
    max_len = max(len(core_a), len(core_b))
    pa = core_a + (0,) * (max_len - len(core_a))
    pb = core_b + (0,) * (max_len - len(core_b))
    if pa != pb:
        return 1 if pa > pb else -1

    # No prerelease > any prerelease
    if not pre_a and not pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1

    for ta, tb in zip(pre_a, pre_b, strict=False):
        if ta == tb:
            continue
        if ta[0] != tb[0]:
            # Numeric identifiers have lower precedence than non-numeric
            return -1 if ta[0] < tb[0] else 1
        if ta[0] == 1:
            return -1 if str(ta[1]) < str(tb[1]) else 1
        return -1 if int(ta[1]) < int(tb[1]) else 1
    return (len(pre_a) > len(pre_b)) - (len(pre_a) < len(pre_b))


def _compare_maven(a: str, b: str) -> int:
    def tokenize(v: str) -> list[tuple[int, int | str]]:
        tokens: list[tuple[int, int | str]] = []
        for part in re.split(r"[.\-_]+", v.strip()):
            if not part:
                continue
            if part.isdigit():
                tokens.append((1, int(part)))
            else:
                low = part.lower()
                if low in _MAVEN_QUALIFIER_RANK:
                    tokens.append((0, _MAVEN_QUALIFIER_RANK[low]))
                else:
                    tokens.append((2, low))
        return tokens

    ta, tb = tokenize(a), tokenize(b)
    max_len = max(len(ta), len(tb))
    for i in range(max_len):
        ia = ta[i] if i < len(ta) else (1, 0)
        ib = tb[i] if i < len(tb) else (1, 0)
        if ia == ib:
            continue
        if ia[0] != ib[0]:
            return -1 if ia[0] < ib[0] else 1
        if ia[0] == 2:
            return -1 if str(ia[1]) < str(ib[1]) else 1
        return -1 if int(ia[1]) < int(ib[1]) else 1
    return 0


def compare_versions(a: str, b: str, ecosystem: str) -> int:
    """Compare two version strings for ``ecosystem``, returning -1, 0, or 1."""
    if a == b:
        return 0
    if ecosystem == "PyPI":
        return _compare_pep440(a, b)
    if ecosystem == "Maven":
        return _compare_maven(a, b)
    return _compare_semver(a, b)


_OSV_EVENT_ORDER = {
    "introduced": 0,
    "fixed": 1,
    "limit": 1,
    "last_affected": 2,
}


def is_version_in_range(
    version: str,
    version_range: dict[str, Any],
    ecosystem: str,
) -> bool:
    """Evaluate a single OSV ``ranges[]`` entry against ``version``."""
    ver = version.strip()
    if (
        not ver
        or any(ch in _UNPINNED_VERSION_CHARS for ch in ver)
        or ver == "+"
        or ver.endswith("+")
        or ".+" in ver
    ):
        return False
    range_type = str(version_range.get("type") or "").upper()
    if range_type not in ("ECOSYSTEM", "SEMVER"):
        return False
    events = version_range.get("events")
    if not isinstance(events, list) or not events:
        return False

    eco = "SemVer" if range_type == "SEMVER" else ecosystem
    parsed_events: list[tuple[str, str]] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        for kind in ("introduced", "fixed", "last_affected", "limit"):
            if kind in event:
                parsed_events.append((kind, str(event[kind])))
                break

    if not parsed_events:
        return False

    def _event_sentinel_rank(kind: str, ver: str) -> int:
        if kind == "introduced" and ver == "0":
            return -1
        if kind == "limit" and ver == "*":
            return 1
        return 0

    def _compare_events(a: tuple[str, str], b: tuple[str, str]) -> int:
        kind_a, ver_a = a
        kind_b, ver_b = b
        rank_a = _event_sentinel_rank(kind_a, ver_a)
        rank_b = _event_sentinel_rank(kind_b, ver_b)
        if rank_a != rank_b:
            return -1 if rank_a < rank_b else 1
        if rank_a == 0:
            cmp_ver = compare_versions(ver_a, ver_b, eco)
            if cmp_ver != 0:
                return cmp_ver
        order_a = _OSV_EVENT_ORDER[kind_a]
        order_b = _OSV_EVENT_ORDER[kind_b]
        return (order_a > order_b) - (order_a < order_b)

    parsed_events.sort(key=cmp_to_key(_compare_events))

    in_affected = False
    for kind, event_ver in parsed_events:
        if kind == "introduced":
            if event_ver == "0" or compare_versions(version, event_ver, eco) >= 0:
                in_affected = True
        elif kind == "fixed":
            if in_affected and compare_versions(version, event_ver, eco) >= 0:
                in_affected = False
        elif kind == "last_affected":
            if in_affected and compare_versions(version, event_ver, eco) > 0:
                in_affected = False
        elif (
            kind == "limit"
            and event_ver != "*"
            and in_affected
            and compare_versions(version, event_ver, eco) >= 0
        ):
            in_affected = False
    return in_affected


def is_version_affected(
    version: str,
    affected_entry: dict[str, Any],
    ecosystem: str,
) -> bool:
    """Return True if ``version`` is matched by an OSV ``affected[]`` entry."""
    if not version:
        return False
    explicit_versions = affected_entry.get("versions")
    if isinstance(explicit_versions, list) and version in explicit_versions:
        return True
    for version_range in affected_entry.get("ranges", []) or []:
        if isinstance(version_range, dict) and is_version_in_range(
            version, version_range, ecosystem
        ):
            return True
    return False
