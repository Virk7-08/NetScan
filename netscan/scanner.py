"""TCP connect scan (asyncio) and UDP scan (threads). Pure stdlib, no privileges needed."""
from __future__ import annotations

import asyncio
import errno
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable

OPEN, CLOSED, FILTERED, OPEN_FILTERED = "open", "closed", "filtered", "open|filtered"

_UNREACHABLE = {
    getattr(errno, name)
    for name in ("ENETUNREACH", "EHOSTUNREACH", "ENETDOWN", "EHOSTDOWN")
    if hasattr(errno, name)
}
_NO_FDS = {errno.EMFILE, errno.ENFILE}


@dataclass
class PortResult:
    port: int
    proto: str
    state: str
    reason: str = ""
    ttl: int | None = None
    window: int | None = None
    data: bytes | None = None  # UDP reply payload, when any


# ---------------------------------------------------------------- TCP connect scan

async def _probe(ip: str, port: int, timeout: float, retries: int) -> PortResult:
    for _ in range(retries + 1):
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except asyncio.TimeoutError:
            continue
        except ConnectionRefusedError:
            return PortResult(port, "tcp", CLOSED, "conn-refused")
        except OSError as exc:
            if exc.errno in _NO_FDS:
                await asyncio.sleep(0.25)
                continue
            if exc.errno in _UNREACHABLE:
                return PortResult(port, "tcp", FILTERED, "unreachable")
            return PortResult(port, "tcp", FILTERED, exc.strerror or "error")
        else:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return PortResult(port, "tcp", OPEN, "syn-ack")
    return PortResult(port, "tcp", FILTERED, "no-response")


async def connect_scan(
    ip: str,
    ports: list[int],
    timeout: float = 1.5,
    workers: int = 300,
    retries: int = 1,
    gate: asyncio.Semaphore | None = None,
    on_done: Callable[[], None] | None = None,
) -> list[PortResult]:
    """Full-connect scan. `gate` is an optional semaphore shared across hosts."""
    results: list[PortResult] = []
    it = iter(ports)  # shared iterator: safe, there is no await between next() calls

    async def worker() -> None:
        for port in it:
            if gate is not None:
                async with gate:
                    res = await _probe(ip, port, timeout, retries)
            else:
                res = await _probe(ip, port, timeout, retries)
            results.append(res)
            if on_done:
                on_done()

    n = max(1, min(workers, len(ports)))
    await asyncio.gather(*(worker() for _ in range(n)))
    return sorted(results, key=lambda r: r.port)


# ---------------------------------------------------------------- UDP scan

def _dns_version_query() -> bytes:
    # CHAOS TXT version.bind: asks a resolver to identify itself (BIND, dnsmasq, ...)
    return (b"\x4e\x53\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07version\x04bind\x00\x00\x10\x00\x03")


UDP_PROBES: dict[int, bytes] = {
    53: _dns_version_query(),
    69: b"\x00\x01netscan-probe\x00octet\x00",  # TFTP read request for a file that should not exist
    123: b"\x1b" + b"\x00" * 47,  # NTP v3 client request
    137: (b"\x80\xf0\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x20"
          b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"),  # NBSTAT wildcard
    161: bytes.fromhex(  # SNMPv1 GetRequest sysDescr.0, community "public"
        "3029020100040670 75626c6963a01c02040000000102010002010030 0e300c06082b060102010101000500".replace(" ", "")
    ),
    623: bytes.fromhex("0600ff06 0000 11be 80 00 00 00".replace(" ", "")),  # RMCP/ASF presence ping
    1900: (b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
           b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n'),
    11211: b"\x00\x00\x00\x00\x00\x01\x00\x00version\r\n",  # memcached UDP frame header + version
}


def _udp_probe(ip: str, port: int, timeout: float, retries: int, delay: float) -> PortResult:
    family = socket.AF_INET6 if ipaddress.ip_address(ip).version == 6 else socket.AF_INET
    payload = UDP_PROBES.get(port, b"")
    for _ in range(retries + 1):
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
            sock.send(payload)
            data = sock.recv(4096)
            return PortResult(port, "udp", OPEN, "udp-response", data=data)
        except ConnectionRefusedError:
            return PortResult(port, "udp", CLOSED, "icmp-port-unreachable")
        except socket.timeout:
            pass
        except OSError as exc:
            if exc.errno in _UNREACHABLE:
                return PortResult(port, "udp", FILTERED, "unreachable")
        finally:
            sock.close()
        if delay:
            import time
            time.sleep(delay)
    return PortResult(port, "udp", OPEN_FILTERED, "no-response")


def udp_scan(
    ip: str,
    ports: list[int],
    timeout: float = 1.5,
    retries: int = 1,
    workers: int = 48,
    delay: float = 0.0,
    on_done: Callable[[], None] | None = None,
) -> list[PortResult]:
    """Blocking UDP scan; call via asyncio.to_thread from async code.

    Note: Linux rate-limits ICMP unreachables (about 1/s per host), so on a Linux target
    closed ports can show up as open|filtered. Keep the port list short.
    """
    def one(p: int) -> PortResult:
        res = _udp_probe(ip, p, timeout, retries, delay)
        if on_done:
            on_done()
        return res

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports)))) as pool:
        return sorted(pool.map(one, ports), key=lambda r: r.port)
