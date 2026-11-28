"""Host discovery: ICMP echo, TCP ping, ARP cache, reverse DNS."""
from __future__ import annotations

import asyncio
import os
import random
import socket
import struct
import time
from dataclasses import dataclass

from .synscan import checksum

PING_PORTS = (443, 80, 22, 445, 3389, 8080, 25, 21)


@dataclass
class Discovery:
    up: bool
    method: str = ""
    rtt_ms: float | None = None
    ttl: int | None = None
    mac: str | None = None


def _echo_request(ident: int, seq: int) -> bytes:
    payload = b"netscan-ping"
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    return struct.pack("!BBHHH", 8, 0, checksum(hdr + payload), ident, seq) + payload


def icmp_ping(ip: str, timeout: float = 1.0) -> tuple[bool, float | None, int | None]:
    """ICMP echo. Raw socket (root) gives the reply TTL; unprivileged datagram ICMP does not."""
    if ":" in ip:
        return False, None, None
    ident, seq = os.getpid() & 0xFFFF, random.randint(1, 65535)
    for kind in (socket.SOCK_RAW, socket.SOCK_DGRAM):
        try:
            sock = socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP)
        except OSError:
            continue
        try:
            start = time.monotonic()
            sock.sendto(_echo_request(ident, seq), (ip, 0))
            while True:
                left = timeout - (time.monotonic() - start)
                if left <= 0:
                    return False, None, None
                sock.settimeout(left)
                try:
                    pkt, addr = sock.recvfrom(1024)
                except socket.timeout:
                    return False, None, None
                if addr[0] != ip:
                    continue
                ttl = None
                if kind == socket.SOCK_RAW:
                    ttl, icmp = pkt[8], pkt[(pkt[0] & 0x0F) * 4:]
                    if len(icmp) >= 6 and struct.unpack("!H", icmp[4:6])[0] != ident:
                        continue
                else:
                    icmp = pkt
                if len(icmp) >= 8 and icmp[0] == 0:
                    return True, (time.monotonic() - start) * 1000, ttl
        except OSError:
            return False, None, None
        finally:
            sock.close()
    return False, None, None


async def tcp_ping(ip: str, ports=PING_PORTS, timeout: float = 1.0) -> tuple[bool, float | None]:
    """A SYN-ACK *or* a RST both prove the host is alive."""
    async def one(port: int):
        start = time.monotonic()
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
            w.close()
        except ConnectionRefusedError:
            pass
        except (asyncio.TimeoutError, OSError):
            return None
        return (time.monotonic() - start) * 1000

    rtts = [r for r in await asyncio.gather(*(one(p) for p in ports)) if r is not None]
    return (True, min(rtts)) if rtts else (False, None)


def arp_lookup(ip: str) -> str | None:
    """MAC from the kernel ARP table (Linux). Only meaningful for hosts on the local segment."""
    try:
        with open("/proc/net/arp", encoding="ascii") as fh:
            next(fh, None)
            for line in fh:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == ip and parts[3] != "00:00:00:00:00:00":
                    return parts[3]
    except OSError:
        pass
    return None


async def discover(ip: str, timeout: float = 1.0, icmp: bool = True, ports=PING_PORTS) -> Discovery:
    jobs = [tcp_ping(ip, ports, timeout)]
    if icmp:
        jobs.append(asyncio.to_thread(icmp_ping, ip, timeout))
    res = await asyncio.gather(*jobs)
    tcp_up, tcp_rtt = res[0]
    icmp_up, icmp_rtt, ttl = res[1] if icmp else (False, None, None)
    mac = arp_lookup(ip)  # read after probing so the cache is warm
    methods = [m for m, ok in (("icmp", icmp_up), ("tcp", tcp_up), ("arp", bool(mac))) if ok]
    rtts = [r for r in (icmp_rtt, tcp_rtt) if r is not None]
    return Discovery(bool(methods), "+".join(methods), min(rtts) if rtts else None, ttl, mac)


async def reverse_dns(ip: str, timeout: float = 2.0) -> str | None:
    try:
        name, _, _ = await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), timeout)
        return name
    except (asyncio.TimeoutError, OSError):
        return None
