"""CVSS base score computation and canonical severity mapping.

Supports CVSS v4.0, CVSS v3.0 / v3.1, and CVSS v2.0 vectors.
"""

from __future__ import annotations

import math
from typing import Any

from py_osv_scanner.cvss4 import cvss4_base_score as cvss4_base_score

_CVSS3_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS3_PRIVILEGES: dict[str, dict[str, float]] = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
_REQUIRED_CVSS3_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

_CVSS2_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"L": 0.395, "A": 0.646, "N": 1.0},
    "AC": {"H": 0.35, "M": 0.61, "L": 0.71},
    "AU": {"M": 0.45, "S": 0.56, "N": 0.704},
    "C": {"N": 0.0, "P": 0.275, "C": 0.660},
    "I": {"N": 0.0, "P": 0.275, "C": 0.660},
    "A": {"N": 0.0, "P": 0.275, "C": 0.660},
}
_REQUIRED_CVSS2_METRICS = ("AV", "AC", "AU", "C", "I", "A")


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup: smallest one-decimal number >= value."""
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def _parse_cvss3_vector(vector: str) -> dict[str, str] | None:
    parts = vector.strip().split("/")
    if not parts or not parts[0].upper().startswith("CVSS:3"):
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, separator, value = part.partition(":")
        if separator:
            metrics[key.upper()] = value.upper()
    if any(metric not in metrics for metric in _REQUIRED_CVSS3_METRICS):
        return None
    return metrics


def cvss3_base_score(vector: str) -> float | None:
    """Return the CVSS v3.0/v3.1 base score for ``vector`` or None if unparsable."""
    metrics = _parse_cvss3_vector(vector)
    if metrics is None:
        return None
    try:
        scope = metrics["S"]
        weights = {
            name: _CVSS3_WEIGHTS[name][metrics[name]]
            for name in ("AV", "AC", "UI", "C", "I", "A")
        }
        privileges = _CVSS3_PRIVILEGES[scope][metrics["PR"]]
    except KeyError:
        return None
    impact_subscore = 1 - ((1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"]))
    if scope == "U":
        impact = 6.42 * impact_subscore
    else:
        impact = 7.52 * (impact_subscore - 0.029) - 3.25 * (impact_subscore - 0.02) ** 15
    exploitability = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _roundup(min(impact + exploitability, 10.0))
    return _roundup(min(1.08 * (impact + exploitability), 10.0))


def cvss2_base_score(vector: str) -> float | None:
    """Return the CVSS v2.0 base score for ``vector`` or None if unparsable."""
    cleaned = vector.strip().strip("()")
    if cleaned.upper().startswith("CVSS:2.0/"):
        cleaned = cleaned[len("CVSS:2.0/") :]
    if not cleaned or cleaned.upper().startswith("CVSS:"):
        return None
    metrics: dict[str, str] = {}
    for part in cleaned.split("/"):
        key, separator, value = part.partition(":")
        if separator:
            metrics[key.upper()] = value.upper()
    if any(metric not in metrics for metric in _REQUIRED_CVSS2_METRICS):
        return None
    try:
        av = _CVSS2_WEIGHTS["AV"][metrics["AV"]]
        ac = _CVSS2_WEIGHTS["AC"][metrics["AC"]]
        au = _CVSS2_WEIGHTS["AU"][metrics["AU"]]
        conf = _CVSS2_WEIGHTS["C"][metrics["C"]]
        integ = _CVSS2_WEIGHTS["I"][metrics["I"]]
        avail = _CVSS2_WEIGHTS["A"][metrics["A"]]
    except KeyError:
        return None
    impact = 10.41 * (1.0 - (1.0 - conf) * (1.0 - integ) * (1.0 - avail))
    exploitability = 20.0 * av * ac * au
    f_impact = 0.0 if impact == 0.0 else 1.176
    raw = ((0.6 * impact) + (0.4 * exploitability) - 1.5) * f_impact
    return round(max(0.0, min(raw, 10.0)), 1)


def parse_numeric_score(value: object) -> float | None:
    """Parse a numeric CVSS score if present."""
    if value in (None, ""):
        return None
    try:
        score = float(str(value))
    except ValueError:
        return None
    if math.isnan(score) or math.isinf(score) or score < 0.0 or score > 10.0:
        return None
    return score


def cvss_vector_base_score(vector: str) -> float | None:
    """Compute a CVSS base score from a numeric string or CVSS v4.0/v3.x/v2.0 vector."""
    numeric = parse_numeric_score(vector)
    if numeric is not None:
        return numeric
    stripped = vector.strip()
    upper = stripped.upper()
    if upper.startswith("CVSS:4.0/"):
        return cvss4_base_score(stripped)
    if upper.startswith("CVSS:3"):
        return cvss3_base_score(stripped)
    return cvss2_base_score(stripped)


def score_from_severity_entry(entry: dict[str, Any]) -> float | None:
    """Extract a numeric CVSS base score from an OSV ``severity`` list item."""
    raw = entry.get("score")
    if not isinstance(raw, (str, int, float)):
        return None
    return cvss_vector_base_score(str(raw))


def cvss_score_to_severity(score: float) -> str:
    """Map a CVSS base score onto the canonical severity scale (CVSS v3 bands)."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"
