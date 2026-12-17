"""Version comparison. Schemes that cannot be compared return None instead of a guess."""

import re
from itertools import zip_longest

_GENERIC = re.compile(r"^v?(\d+(?:\.\d+)*)([a-z]|[-_.+~]?(?:alpha|beta|rc|dev|pre)[-_.]?\d*)?$", re.I)
_PRERELEASE = re.compile(r"(alpha|beta|rc|dev|pre)", re.I)


def parse(version: str) -> tuple[tuple[int, ...], int, str, int] | None:
    """Upstream versions such as 1.18.0, 1.1.1k and 5.0.0-beta3. NGINX Plus "r22" is not comparable."""
    hit = _GENERIC.match(version.strip())
    if not hit:
        return None
    numbers = tuple(int(part) for part in hit.group(1).split("."))
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers = numbers[:-1]
    suffix = (hit.group(2) or "").lower()
    pre = _PRERELEASE.search(suffix)
    if pre:
        return numbers, -1, pre.group(1), int(re.sub(r"\D", "", suffix) or 0)
    return numbers, (1 if suffix else 0), suffix, 0


def compare(a: str, b: str) -> int | None:
    left, right = parse(a), parse(b)
    if left is None or right is None:
        return None
    return (left > right) - (left < right)


def in_range(version: str, rule: dict) -> bool | None:
    """Does `version` fall in a CPE match rule? None means the versions cannot be compared."""
    if rule.get("version") not in (None, "", "*", "-"):
        exact = rule["version"] + (f"-{rule['update']}" if rule.get("update") else "")
        order = compare(version, exact)
        return None if order is None else order == 0
    bounds = (("start", 1), ("end", -1))
    for name, direction in bounds:
        if rule.get(name):
            order = compare(version, rule[name])
            if order is None:
                return None
            if order == -direction or (order == 0 and not rule.get(f"{name}_incl")):
                return False
    return True


def caret_bounds(declared: str) -> tuple[str, str] | None:
    """^4.22.1 allows 4.22.1 up to but not including 5; ~4.22.1 stops before 4.23."""
    hit = re.fullmatch(r"([~^])(\d+)\.(\d+)(?:\.(\d+))?", declared)
    if not hit:
        return None
    major, minor = int(hit.group(2)), int(hit.group(3))
    return declared[1:], f"{major + 1}.0" if hit.group(1) == "^" else f"{major}.{minor + 1}"


def range_overlaps(declared: str, rule: dict) -> bool | None:
    bounds = caret_bounds(declared)
    if bounds is None:
        return None
    low, high = bounds
    if rule.get("version") not in (None, "", "*", "-"):
        above, below = compare(rule["version"], low), compare(rule["version"], high)
        return None if above is None or below is None else above >= 0 and below < 0
    if rule.get("end"):
        order = compare(low, rule["end"])
        if order is None:
            return None
        if order > 0 or (order == 0 and not rule.get("end_incl")):
            return False
    if rule.get("start"):
        order = compare(high, rule["start"])
        if order is None:
            return None
        if order <= 0:
            return False
    return True


# --- Debian package versions (deb-version(7)) -------------------------------------------------


def _order(char: str) -> int:
    if char == "~":
        return -1
    return ord(char) if char.isalpha() else ord(char) + 256


def _compare_part(a: str, b: str) -> int:
    for (text_a, num_a), (text_b, num_b) in zip_longest(
        re.findall(r"(\D*)(\d*)", a), re.findall(r"(\D*)(\d*)", b), fillvalue=("", "")
    ):
        for x, y in zip_longest(text_a, text_b):
            order_a, order_b = (0 if c is None else _order(c) for c in (x, y))
            if order_a != order_b:
                return 1 if order_a > order_b else -1
        if int(num_a or 0) != int(num_b or 0):
            return 1 if int(num_a or 0) > int(num_b or 0) else -1
    return 0


def compare_deb(a: str, b: str) -> int:
    def split(value: str) -> tuple[int, str, str]:
        epoch, _, rest = value.rpartition(":")
        upstream, dash, revision = rest.rpartition("-")
        return int(epoch or 0), upstream if dash else rest, revision if dash else "0"

    left, right = split(a), split(b)
    if left[0] != right[0]:
        return 1 if left[0] > right[0] else -1
    return _compare_part(left[1], right[1]) or _compare_part(left[2], right[2])


def split_package(version: str) -> tuple[str, str]:
    """7.4.3-4ubuntu2.18 is upstream 7.4.3 packaged as the full string; 1.18.0 has no package part."""
    upstream, dash, revision = version.partition("-")
    if dash and re.match(r"^\d", revision) and re.search(r"ubuntu|deb|[+~]|^\d+(\.\d+)*$", revision):
        return upstream, version
    return version, ""
