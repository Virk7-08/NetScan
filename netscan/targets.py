"""Target parsing: hostnames, IPs, CIDR blocks, octet ranges, files, exclusions."""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Iterable, Iterator

DEFAULT_LIMIT = 65536


class TargetError(ValueError):
    """Raised for unparseable or unreasonably large target specs."""


@dataclass(frozen=True)
class Target:
    ip: str
    hostname: str | None = None


_SHORT_RANGE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")
_FULL_RANGE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$")


def _check_size(n: int, spec: str, limit: int) -> None:
    if n > limit:
        raise TargetError(
            f"{spec!r} expands to {n} addresses (limit {limit}); raise it with --max-hosts"
        )


def _expand_literal(spec: str, limit: int) -> Iterator[str] | None:
    """Expand IP / CIDR / range specs. Returns None when spec is not a literal form."""
    m = _SHORT_RANGE.match(spec)
    if m:
        prefix, lo, hi = m.group(1), int(m.group(2)), int(m.group(3))
        try:
            ipaddress.IPv4Address(prefix + "0")
        except ValueError:
            raise TargetError(f"bad range {spec!r}") from None
        if not 0 <= lo <= hi <= 255:
            raise TargetError(f"bad range {spec!r}")
        return iter([f"{prefix}{i}" for i in range(lo, hi + 1)])

    m = _FULL_RANGE.match(spec)
    if m:
        try:
            a = ipaddress.IPv4Address(m.group(1))
            b = ipaddress.IPv4Address(m.group(2))
        except ValueError:
            raise TargetError(f"bad range {spec!r}") from None
        if int(b) < int(a):
            raise TargetError(f"range end before start in {spec!r}")
        _check_size(int(b) - int(a) + 1, spec, limit)
        return (str(ipaddress.IPv4Address(i)) for i in range(int(a), int(b) + 1))

    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        return None
    _check_size(net.num_addresses, spec, limit)
    if net.version == 4 and net.prefixlen <= 30:
        return (str(h) for h in net.hosts())  # skip network + broadcast
    return (str(a) for a in net)


def _resolve(name: str) -> str:
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetError(f"cannot resolve {name!r}: {exc.strerror or exc}") from None
    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    return (v4 or [i[4][0] for i in infos])[0]


def read_target_file(path: str) -> list[str]:
    specs: list[str] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split("#", 1)[0]
            specs.extend(tok for tok in re.split(r"[\s,]+", line) if tok)
    return specs


def parse_targets(
    specs: Iterable[str],
    exclude: Iterable[str] = (),
    limit: int = DEFAULT_LIMIT,
) -> list[Target]:
    excluded: set[str] = set()
    for spec in exclude:
        spec = spec.strip()
        if not spec:
            continue
        lit = _expand_literal(spec, limit)
        excluded.update(lit if lit is not None else [_resolve(spec)])

    seen: set[str] = set()
    out: list[Target] = []
    for spec in specs:
        spec = spec.strip()
        if not spec or spec.startswith("#"):
            continue
        lit = _expand_literal(spec, limit)
        pairs = ((ip, None) for ip in lit) if lit is not None else [(_resolve(spec), spec)]
        for ip, host in pairs:
            if ip in excluded or ip in seen:
                continue
            seen.add(ip)
            out.append(Target(ip, host))
            if len(out) > limit:
                raise TargetError(f"more than {limit} targets; raise it with --max-hosts")
    return out
