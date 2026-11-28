"""Half-open (SYN) TCP scan over raw sockets. Linux + root only, IPv4 only.

BSD/macOS do not deliver inbound TCP to raw sockets, so there is no portable stdlib
implementation; on those platforms (and Windows) the engine falls back to connect scan.
"""
from __future__ import annotations

import os
import random
import socket
import struct
import sys
import threading
import time
from typing import Callable

from .scanner import CLOSED, FILTERED, OPEN, PortResult

_SYN, _ACK, _RST = 0x02, 0x10, 0x04


def available() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        if os.geteuid() != 0:
            return False
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.close()
        return True
    except (OSError, AttributeError):
        return False


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def local_ip_for(dst: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst, 9))
        return s.getsockname()[0]
    finally:
        s.close()


def build_syn(src_ip: str, dst_ip: str, sport: int, dport: int, seq: int) -> bytes:
    """TCP header (24 bytes, MSS option) - the kernel prepends the IPv4 header."""
    hdr = struct.pack("!HHLLBBHHH", sport, dport, seq, 0, 6 << 4, _SYN, 1024, 0, 0)
    hdr += b"\x02\x04\x05\xb4"  # MSS 1460
    pseudo = (socket.inet_aton(src_ip) + socket.inet_aton(dst_ip)
              + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(hdr)))
    csum = checksum(pseudo + hdr)
    return hdr[:16] + struct.pack("!H", csum) + hdr[18:]


class _Receiver(threading.Thread):
    def __init__(self, dst_ip: str, sport: int, ports: set[int]):
        super().__init__(daemon=True)
        self.dst_ip, self.sport, self.ports = dst_ip, sport, ports
        self.results: dict[int, tuple[str, int, int]] = {}
        self._halt = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        self.sock.settimeout(0.1)

    def run(self) -> None:
        while not self._halt.is_set():
            try:
                pkt, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if addr[0] != self.dst_ip or len(pkt) < 20:
                continue
            ihl = (pkt[0] & 0x0F) * 4
            if len(pkt) < ihl + 16:
                continue
            ttl = pkt[8]
            sp, dp, _seq, _ack, _off, flags, win = struct.unpack("!HHLLBBH", pkt[ihl:ihl + 16])
            if dp != self.sport or sp not in self.ports or sp in self.results:
                continue
            if flags & (_SYN | _ACK) == (_SYN | _ACK):
                self.results[sp] = (OPEN, ttl, win)
            elif flags & _RST:
                self.results[sp] = (CLOSED, ttl, win)

    def stop(self) -> None:
        self._halt.set()
        self.join(timeout=1)
        self.sock.close()


def syn_scan(
    ip: str,
    ports: list[int],
    timeout: float = 1.5,
    retries: int = 1,
    max_rate: int = 3000,
    on_done: Callable[[], None] | None = None,
) -> list[PortResult]:
    """Blocking SYN scan (run with asyncio.to_thread). Unanswered ports are reported filtered."""
    src = local_ip_for(ip)
    sport = random.randint(40000, 60000)
    rx = _Receiver(ip, sport, set(ports))
    rx.start()
    tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    pending = list(ports)
    try:
        for _attempt in range(retries + 1):
            burst = max(1, min(200, max_rate // 10)) if max_rate else 0
            for i, port in enumerate(pending, 1):
                tx.sendto(build_syn(src, ip, sport, port, random.getrandbits(32)), (ip, 0))
                if burst and i % burst == 0:
                    time.sleep(burst / max_rate)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if all(p in rx.results for p in pending):
                    break
                time.sleep(0.02)
            pending = [p for p in pending if p not in rx.results]
            if not pending:
                break
    finally:
        tx.close()
        rx.stop()

    out = []
    for port in ports:
        if port in rx.results:
            state, ttl, win = rx.results[port]
            out.append(PortResult(port, "tcp", state, "syn-ack" if state == OPEN else "rst", ttl, win))
        else:
            out.append(PortResult(port, "tcp", FILTERED, "no-response"))
        if on_done:
            on_done()
    return sorted(out, key=lambda r: r.port)
