"""Version parsing and range matching that copes with OpenSSH '8.9p1' and OpenSSL '1.0.1f' styles."""
from __future__ import annotations

import operator
import re
from functools import lru_cache

_TOKEN = re.compile(r"\d+|[A-Za-z]+")
_OPS = {">=": operator.ge, "<=": operator.le, "==": operator.eq, ">": operator.gt, "<": operator.lt}
_CLAUSE = re.compile(r"^\s*(>=|<=|==|>|<)\s*(\S+)\s*$")


@lru_cache(maxsize=4096)
def parse_version(text: str) -> tuple:
    """Tokenise into comparable tuples. Numbers sort above letters at the same position,
    and a longer version sorts above its prefix (so 1.0.1 < 1.0.1f and 9.8 < 9.8p1)."""
    key = []
    for tok in _TOKEN.findall(text or ""):
        key.append((1, int(tok), "") if tok.isdigit() else (0, 0, tok.lower()))
    return tuple(key)


def compare(a: str, b: str) -> int:
    pa, pb = parse_version(a), parse_version(b)
    return (pa > pb) - (pa < pb)


def in_range(version: str, spec: str) -> bool:
    """spec is a comma-separated AND of clauses, e.g. '>=2.4.49,<=2.4.50'."""
    pv = parse_version(version)
    if not pv:
        return False
    for clause in spec.split(","):
        m = _CLAUSE.match(clause)
        if not m:
            raise ValueError(f"bad version clause {clause!r} in {spec!r}")
        if not _OPS[m.group(1)](pv, parse_version(m.group(2))):
            return False
    return True


def in_any_range(version: str, specs: list[str]) -> bool:
    return any(in_range(version, s) for s in specs)
