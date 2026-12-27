"""CVSS v4.0 base/threat/environmental score computation.

MacroVector lookup table and scoring algorithm derived from the FIRST.org
CVSS v4.0 reference specification (BSD-2-Clause).
"""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

_REQUIRED_CVSS4_METRICS = (
    "AV",
    "AC",
    "AT",
    "PR",
    "UI",
    "VC",
    "VI",
    "VA",
    "SC",
    "SI",
    "SA",
)

_CVSS4_LEVELS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

_MAX_COMPOSED_EQ1: dict[int, tuple[str, ...]] = {
    0: ("AV:N/PR:N/UI:N/",),
    1: ("AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"),
    2: ("AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"),
}
_MAX_COMPOSED_EQ2: dict[int, tuple[str, ...]] = {
    0: ("AC:L/AT:N/",),
    1: ("AC:H/AT:N/", "AC:L/AT:P/"),
}
_MAX_COMPOSED_EQ3_EQ6: dict[tuple[int, int], tuple[str, ...]] = {
    (0, 0): ("VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/",),
    (0, 1): ("VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"),
    (1, 0): ("VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"),
    (1, 1): (
        "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
        "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
        "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
        "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
        "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
    ),
    (2, 1): ("VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/",),
}
_MAX_COMPOSED_EQ4: dict[int, tuple[str, ...]] = {
    0: ("SC:H/SI:S/SA:S/",),
    1: ("SC:H/SI:H/SA:H/",),
    2: ("SC:L/SI:L/SA:L/",),
}
_MAX_COMPOSED_EQ5: dict[int, tuple[str, ...]] = {
    0: ("E:A/",),
    1: ("E:P/",),
    2: ("E:U/",),
}

_MAX_SEVERITY_EQ1: dict[int, int] = {0: 1, 1: 4, 2: 5}
_MAX_SEVERITY_EQ2: dict[int, int] = {0: 1, 1: 2}
_MAX_SEVERITY_EQ3_EQ6: dict[tuple[int, int], int] = {
    (0, 0): 7,
    (0, 1): 6,
    (1, 0): 8,
    (1, 1): 8,
    (2, 1): 10,
}
_MAX_SEVERITY_EQ4: dict[int, int] = {0: 6, 1: 5, 2: 4}

# Official FIRST CVSS v4.0 MacroVector lookup table
_CVSS4_LOOKUP: dict[str, float] = {
    "000000": 10.0,
    "000001": 9.9,
    "000010": 9.8,
    "000011": 9.5,
    "000020": 9.5,
    "000021": 9.2,
    "000100": 10.0,
    "000101": 9.6,
    "000110": 9.3,
    "000111": 8.7,
    "000120": 9.1,
    "000121": 8.1,
    "000200": 9.3,
    "000201": 9.0,
    "000210": 8.9,
    "000211": 8.0,
    "000220": 8.1,
    "000221": 6.8,
    "001000": 9.8,
    "001001": 9.5,
    "001010": 9.5,
    "001011": 9.2,
    "001020": 9.0,
    "001021": 8.4,
    "001100": 9.3,
    "001101": 9.2,
    "001110": 8.9,
    "001111": 8.1,
    "001120": 8.1,
    "001121": 6.5,
    "001200": 8.8,
    "001201": 8.0,
    "001210": 7.8,
    "001211": 7.0,
    "001220": 6.9,
    "001221": 4.8,
    "002001": 9.2,
    "002011": 8.2,
    "002021": 7.2,
    "002101": 7.9,
    "002111": 6.9,
    "002121": 5.0,
    "002201": 6.9,
    "002211": 5.5,
    "002221": 2.7,
    "010000": 9.9,
    "010001": 9.7,
    "010010": 9.5,
    "010011": 9.2,
    "010020": 9.2,
    "010021": 8.5,
    "010100": 9.5,
    "010101": 9.1,
    "010110": 9.0,
    "010111": 8.3,
    "010120": 8.4,
    "010121": 7.1,
    "010200": 9.2,
    "010201": 8.1,
    "010210": 8.2,
    "010211": 7.1,
    "010220": 7.2,
    "010221": 5.3,
    "011000": 9.5,
    "011001": 9.3,
    "011010": 9.2,
    "011011": 8.5,
    "011020": 8.5,
    "011021": 7.3,
    "011100": 9.2,
    "011101": 8.2,
    "011110": 8.0,
    "011111": 7.2,
    "011120": 7.0,
    "011121": 5.9,
    "011200": 8.4,
    "011201": 7.0,
    "011210": 7.1,
    "011211": 5.2,
    "011220": 5.0,
    "011221": 3.0,
    "012001": 8.6,
    "012011": 7.5,
    "012021": 5.2,
    "012101": 7.1,
    "012111": 5.2,
    "012121": 2.9,
    "012201": 6.3,
    "012211": 2.9,
    "012221": 1.7,
    "100000": 9.8,
    "100001": 9.5,
    "100010": 9.4,
    "100011": 8.7,
    "100020": 9.1,
    "100021": 8.1,
    "100100": 9.4,
    "100101": 8.9,
    "100110": 8.6,
    "100111": 7.4,
    "100120": 7.7,
    "100121": 6.4,
    "100200": 8.7,
    "100201": 7.5,
    "100210": 7.4,
    "100211": 6.3,
    "100220": 6.3,
    "100221": 4.9,
    "101000": 9.4,
    "101001": 8.9,
    "101010": 8.8,
    "101011": 7.7,
    "101020": 7.6,
    "101021": 6.7,
    "101100": 8.6,
    "101101": 7.6,
    "101110": 7.4,
    "101111": 5.8,
    "101120": 5.9,
    "101121": 5.0,
    "101200": 7.2,
    "101201": 5.7,
    "101210": 5.7,
    "101211": 5.2,
    "101220": 5.2,
    "101221": 2.5,
    "102001": 8.3,
    "102011": 7.0,
    "102021": 5.4,
    "102101": 6.5,
    "102111": 5.8,
    "102121": 2.6,
    "102201": 5.3,
    "102211": 2.1,
    "102221": 1.3,
    "110000": 9.5,
    "110001": 9.0,
    "110010": 8.8,
    "110011": 7.6,
    "110020": 7.6,
    "110021": 7.0,
    "110100": 9.0,
    "110101": 7.7,
    "110110": 7.5,
    "110111": 6.2,
    "110120": 6.1,
    "110121": 5.3,
    "110200": 7.7,
    "110201": 6.6,
    "110210": 6.8,
    "110211": 5.9,
    "110220": 5.2,
    "110221": 3.0,
    "111000": 8.9,
    "111001": 7.8,
    "111010": 7.6,
    "111011": 6.7,
    "111020": 6.2,
    "111021": 5.8,
    "111100": 7.4,
    "111101": 5.9,
    "111110": 5.7,
    "111111": 5.7,
    "111120": 4.7,
    "111121": 2.3,
    "111200": 6.1,
    "111201": 5.2,
    "111210": 5.7,
    "111211": 2.9,
    "111220": 2.4,
    "111221": 1.6,
    "112001": 7.1,
    "112011": 5.9,
    "112021": 3.0,
    "112101": 5.8,
    "112111": 2.6,
    "112121": 1.5,
    "112201": 2.3,
    "112211": 1.3,
    "112221": 0.6,
    "200000": 9.3,
    "200001": 8.7,
    "200010": 8.6,
    "200011": 7.2,
    "200020": 7.5,
    "200021": 5.8,
    "200100": 8.6,
    "200101": 7.4,
    "200110": 7.4,
    "200111": 6.1,
    "200120": 5.6,
    "200121": 3.4,
    "200200": 7.0,
    "200201": 5.4,
    "200210": 5.2,
    "200211": 4.0,
    "200220": 4.0,
    "200221": 2.2,
    "201000": 8.5,
    "201001": 7.5,
    "201010": 7.4,
    "201011": 5.5,
    "201020": 6.2,
    "201021": 5.1,
    "201100": 7.2,
    "201101": 5.7,
    "201110": 5.5,
    "201111": 4.1,
    "201120": 4.6,
    "201121": 1.9,
    "201200": 5.3,
    "201201": 3.6,
    "201210": 3.4,
    "201211": 1.9,
    "201220": 1.9,
    "201221": 0.8,
    "202001": 6.4,
    "202011": 5.1,
    "202021": 2.0,
    "202101": 4.7,
    "202111": 2.1,
    "202121": 1.1,
    "202201": 2.4,
    "202211": 0.9,
    "202221": 0.4,
    "210000": 8.8,
    "210001": 7.5,
    "210010": 7.3,
    "210011": 5.3,
    "210020": 6.0,
    "210021": 5.0,
    "210100": 7.3,
    "210101": 5.5,
    "210110": 5.9,
    "210111": 4.0,
    "210120": 4.1,
    "210121": 2.0,
    "210200": 5.4,
    "210201": 4.3,
    "210210": 4.5,
    "210211": 2.2,
    "210220": 2.0,
    "210221": 1.1,
    "211000": 7.5,
    "211001": 5.5,
    "211010": 5.8,
    "211011": 4.5,
    "211020": 4.0,
    "211021": 2.1,
    "211100": 6.1,
    "211101": 5.1,
    "211110": 4.8,
    "211111": 1.8,
    "211120": 2.0,
    "211121": 0.9,
    "211200": 4.6,
    "211201": 1.8,
    "211210": 1.7,
    "211211": 0.7,
    "211220": 0.8,
    "211221": 0.2,
    "212001": 5.3,
    "212011": 2.4,
    "212021": 1.4,
    "212101": 2.4,
    "212111": 1.2,
    "212121": 0.5,
    "212201": 1.0,
    "212211": 0.3,
    "212221": 0.1,
}


def _round_half_up_1(value: float) -> float:
    return float(Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def _m(metrics: dict[str, str], metric: str) -> str:
    if metric == "E":
        val = metrics.get("E", "X")
        return "A" if val == "X" else val
    if metric in ("CR", "IR", "AR"):
        val = metrics.get(metric, "X")
        return "H" if val == "X" else val
    modified = metrics.get("M" + metric, "X")
    if modified != "X":
        return modified
    return metrics.get(metric, "X")


def _extract_max_metric(metric: str, max_vector: str) -> str:
    prefix = f"{metric}:"
    idx = max_vector.find(prefix)
    rest = max_vector[idx + len(prefix) :]
    slash = rest.find("/")
    return rest[:slash] if slash != -1 else rest


def _macro_vector(metrics: dict[str, str]) -> tuple[int, int, int, int, int, int]:
    av, pr, ui = _m(metrics, "AV"), _m(metrics, "PR"), _m(metrics, "UI")
    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2

    eq2 = 0 if (_m(metrics, "AC") == "L" and _m(metrics, "AT") == "N") else 1

    vc, vi, va = _m(metrics, "VC"), _m(metrics, "VI"), _m(metrics, "VA")
    if vc == "H" and vi == "H":
        eq3 = 0
    elif vc == "H" or vi == "H" or va == "H":
        eq3 = 1
    else:
        eq3 = 2

    msi, msa = _m(metrics, "MSI"), _m(metrics, "MSA")
    sc, si, sa = _m(metrics, "SC"), _m(metrics, "SI"), _m(metrics, "SA")
    if msi == "S" or msa == "S":
        eq4 = 0
    elif sc == "H" or si == "H" or sa == "H":
        eq4 = 1
    else:
        eq4 = 2

    e_val = _m(metrics, "E")
    eq5 = 0 if e_val == "A" else (1 if e_val == "P" else 2)

    cr, ir, ar = _m(metrics, "CR"), _m(metrics, "IR"), _m(metrics, "AR")
    eq6 = (
        0
        if (cr == "H" and vc == "H")
        or (ir == "H" and vi == "H")
        or (ar == "H" and va == "H")
        else 1
    )
    return (eq1, eq2, eq3, eq4, eq5, eq6)


def cvss4_base_score(vector: str) -> float | None:
    """Compute the CVSS v4.0 score for ``vector`` per FIRST CVSS v4.0 specification."""
    parts = vector.strip().split("/")
    if not parts or parts[0].upper() != "CVSS:4.0":
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, val = part.partition(":")
        if sep:
            metrics[key.upper()] = val.upper()
    if any(req not in metrics for req in _REQUIRED_CVSS4_METRICS):
        return None

    # Validate all metric values present in level tables (including CR, IR, AR and M* overrides)
    for metric_name, table in _CVSS4_LEVELS.items():
        if _m(metrics, metric_name) not in table:
            return None
    if "E" in metrics and metrics["E"] not in ("X", "A", "P", "U"):
        return None

    if all(_m(metrics, m_name) == "N" for m_name in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0

    eq1, eq2, eq3, eq4, eq5, eq6 = _macro_vector(metrics)
    macro_key = f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"
    base_value = _CVSS4_LOOKUP.get(macro_key)
    if base_value is None:
        return None

    score_eq1_next = _CVSS4_LOOKUP.get(f"{eq1 + 1}{eq2}{eq3}{eq4}{eq5}{eq6}")
    score_eq2_next = _CVSS4_LOOKUP.get(f"{eq1}{eq2 + 1}{eq3}{eq4}{eq5}{eq6}")

    if eq3 in (0, 1) and eq6 == 1:
        score_eq36_next = _CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
    elif eq3 == 1 and eq6 == 0:
        score_eq36_next = _CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
    elif eq3 == 0 and eq6 == 0:
        left = _CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6 + 1}")
        right = _CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3 + 1}{eq4}{eq5}{eq6}")
        if left is not None and right is not None:
            score_eq36_next = max(left, right)
        else:
            score_eq36_next = left if left is not None else right
    else:
        score_eq36_next = None

    score_eq4_next = _CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4 + 1}{eq5}{eq6}")
    score_eq5_next = _CVSS4_LOOKUP.get(f"{eq1}{eq2}{eq3}{eq4}{eq5 + 1}{eq6}")

    max_vectors = [
        e1 + e2 + e36 + e4 + e5
        for e1 in _MAX_COMPOSED_EQ1[eq1]
        for e2 in _MAX_COMPOSED_EQ2[eq2]
        for e36 in _MAX_COMPOSED_EQ3_EQ6[(eq3, eq6)]
        for e4 in _MAX_COMPOSED_EQ4[eq4]
        for e5 in _MAX_COMPOSED_EQ5[eq5]
    ]

    distances: dict[str, float] = {}
    for max_vec in max_vectors:
        trial: dict[str, float] = {}
        valid = True
        for metric_name, table in _CVSS4_LEVELS.items():
            cur_val = _m(metrics, metric_name)
            max_val = _extract_max_metric(metric_name, max_vec)
            diff = table[cur_val] - table[max_val]
            if diff < -1e-9:
                valid = False
                break
            trial[metric_name] = diff
        if valid:
            distances = trial
            break

    if not distances:
        return None

    dist_eq1 = distances["AV"] + distances["PR"] + distances["UI"]
    dist_eq2 = distances["AC"] + distances["AT"]
    dist_eq36 = (
        distances["VC"]
        + distances["VI"]
        + distances["VA"]
        + distances["CR"]
        + distances["IR"]
        + distances["AR"]
    )
    dist_eq4 = distances["SC"] + distances["SI"] + distances["SA"]

    step = 0.1
    n_existing = 0
    total_norm = 0.0

    if score_eq1_next is not None:
        n_existing += 1
        total_norm += (base_value - score_eq1_next) * (dist_eq1 / (_MAX_SEVERITY_EQ1[eq1] * step))
    if score_eq2_next is not None:
        n_existing += 1
        total_norm += (base_value - score_eq2_next) * (dist_eq2 / (_MAX_SEVERITY_EQ2[eq2] * step))
    if score_eq36_next is not None:
        n_existing += 1
        total_norm += (base_value - score_eq36_next) * (
            dist_eq36 / (_MAX_SEVERITY_EQ3_EQ6[(eq3, eq6)] * step)
        )
    if score_eq4_next is not None:
        n_existing += 1
        total_norm += (base_value - score_eq4_next) * (dist_eq4 / (_MAX_SEVERITY_EQ4[eq4] * step))
    if score_eq5_next is not None:
        n_existing += 1

    mean_distance = (total_norm / n_existing) if n_existing > 0 else 0.0
    final_score = max(0.0, min(10.0, base_value - mean_distance))
    return _round_half_up_1(final_score)
