"""Finding versions a server does not announce.

A hidden `Server:` header is not the end: default error pages often print the full version, and an SSH
server's algorithm list shows roughly how new OpenSSH is. Everything found this way is an ESTIMATE and is
labelled as such. Version numbers taken from an error page are used for CVE matching (they are what the
server itself printed); algorithm-based ranges are shown but never matched against CVEs.
"""
from __future__ import annotations

import os
import re

from .detect import http_probe
from .fingerprint import ServiceInfo

_PAGE_SIGS = [
    (re.compile(r"Apache/(\d+\.\d+\.\d+)"), "apache"),
    (re.compile(r"nginx/(\d+\.\d+\.\d+)", re.I), "nginx"),
    (re.compile(r"lighttpd/(\d+\.\d+\.\d+)"), "lighttpd"),
    (re.compile(r"Apache Tomcat/(\d+\.\d+\.\d+)"), "tomcat"),
    (re.compile(r"Jetty[ /(](\d+\.\d+\.\d+)"), "jetty"),
    (re.compile(r"Microsoft-IIS/(\d+\.\d+)"), "iis"),
    (re.compile(r"openresty/(\d+\.\d+\.\d+)", re.I), "openresty"),
]


def version_from_page(text: str) -> tuple[str, str] | None:
    for rx, prod in _PAGE_SIGS:
        m = rx.search(text)
        if m:
            return prod, m.group(1)
    return None


async def enrich_http(ip: str, port: int, info: ServiceInfo, timeout: float, host: str | None) -> None:
    """Version hidden in the Server header? Look at the error pages the server generates itself."""
    if not info.http or info.version:
        return
    probes = [("/netscan-" + os.urandom(3).hex(), "GET"), ("/", "BADMETHOD")]
    for path, method in probes:
        got = await http_probe(ip, port, timeout, info.tls, host, path, method)
        if not got or not got.http:
            continue
        text = " ".join(f"{k}: {v}" for k, v in got.http["headers"].items()) + " " + got.http["body_sample"]
        hit = version_from_page(text)
        if hit and (info.product in (None, hit[0]) or info.product in ("apache-coyote", "cloudflare")):
            info.product, info.version, info.confidence = hit[0], hit[1], "medium"
            info.add_component(hit[0], hit[1])
            info.notes.append("version read from an error page (the Server header hides it)")
            return


# (algorithm, first OpenSSH release that offers it)
_SSH_ALGOS = [
    ("mlkem768x25519-sha256", (9, 9)), ("sntrup761x25519-sha512@openssh.com", (8, 5)),
    ("kex-strict-s-v00@openssh.com", (9, 6)), ("ext-info-s", (7, 2)), ("curve25519-sha256", (7, 4)),
    ("rsa-sha2-512", (7, 2)), ("chacha20-poly1305@openssh.com", (6, 5)), ("curve25519-sha256@libssh.org", (6, 5)),
]


def estimate_openssh(kex: dict | None) -> str | None:
    """Lower bound for the OpenSSH release, from the algorithms the server offers."""
    if not kex:
        return None
    offered = {a for v in kex.values() for a in v}
    best = max((v for a, v in _SSH_ALGOS if a in offered), default=None)
    return f"{best[0]}.{best[1]}" if best else None


def enrich_ssh(info: ServiceInfo) -> None:
    if info.service != "ssh" or info.version or not info.ssh:
        return
    low = estimate_openssh(info.ssh)
    if low and info.product in (None, "openssh"):
        info.product = info.product or "openssh"
        info.extra = f"version estimated >= {low} from algorithms"
        info.notes.append("OpenSSH release estimated from its algorithm list (not exact, not used for CVE matching)")
