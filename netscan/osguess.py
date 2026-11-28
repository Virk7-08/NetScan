"""Heuristic OS fingerprinting from TTL, TCP window, service banners and MAC vendor hints.

This is a coarse guess (nmap's -O uses dozens of raw-packet probes). Each hint contributes
weighted evidence; the result lists candidates with a confidence percentage.
"""
from __future__ import annotations

from .models import PortEntry


def initial_ttl(observed: int) -> int:
    """Round the observed TTL up to the nearest common initial value."""
    for start in (32, 64, 128, 255):
        if observed <= start:
            return start
    return 255


def guess_os(ttl: int | None, window: int | None, ports: list[PortEntry], hints: list[str]) -> list[dict]:
    score: dict[str, float] = {}

    def add(name: str, weight: float) -> None:
        score[name] = score.get(name, 0.0) + weight

    if ttl is not None:
        start = initial_ttl(ttl)
        if start == 64:
            add("Linux / Unix-like", 3)
            add("macOS / BSD", 1.5)
        elif start == 128:
            add("Microsoft Windows", 4)
        elif start == 255:
            add("Network device / Solaris", 3)
        elif start == 32:
            add("Legacy Windows / embedded", 2)
    if window is not None:
        if window == 64240 or window == 65535 and ttl and initial_ttl(ttl) == 64:
            add("Linux / Unix-like", 0.5)
        if window == 8192 or window == 64240 and ttl and initial_ttl(ttl) == 128:
            add("Microsoft Windows", 0.5)

    open_services = {p.service for p in ports if p.state == "open"}
    if open_services & {"msrpc", "microsoft-ds", "netbios-ssn", "ms-wbt-server", "wsman", "ms-sql-s"}:
        add("Microsoft Windows", 3)
    if open_services & {"ssh"} and not open_services & {"msrpc", "microsoft-ds"}:
        add("Linux / Unix-like", 1)
    products = {(p.product or "") for p in ports if p.state == "open"}
    if products & {"openssh", "dropbear", "nginx", "apache", "vsftpd", "proftpd", "postfix", "exim", "dovecot",
                   "redis", "memcached", "elasticsearch", "docker"} and not open_services & {"msrpc", "microsoft-ds"}:
        add("Linux / Unix-like", 1.5)      # these servers are overwhelmingly run on Linux/Unix
    if products & {"iis", "kestrel", "microsoft-ftpd", "exchange", "filezilla-server"}:
        add("Microsoft Windows", 3)

    distros: list[str] = []
    for hint in dict.fromkeys(hints):
        if "Windows" in hint:
            add("Microsoft Windows", 5)
        elif hint == "FreeBSD":
            add("macOS / BSD", 4)
        elif "Linux" in hint:
            add("Linux / Unix-like", 4)
            distros.append(hint.replace(" Linux", ""))   # banner told us the distribution

    if not score:
        return []
    total = sum(score.values())
    ranked = sorted(score.items(), key=lambda kv: -kv[1])
    out = []
    for name, s in ranked[:3]:
        if name == "Linux / Unix-like" and distros:
            name = f"Linux / Unix-like ({', '.join(distros)})"
        out.append({"name": name, "confidence": round(100 * s / total)})
    return out
