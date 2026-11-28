"""Network path: traceroute, plus a ping-based TTL helper for the OS guess.

Traceroute uses the system tool (tracert on Windows, traceroute on Linux/macOS) and falls back to a native
raw-socket implementation on Linux when run as root.
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

# ------------------------------------------------------------------ traceroute
_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_RTT = re.compile(r"(<?\d+(?:\.\d+)?)\s*ms")


def _hop_from_line(line: str) -> dict | None:
    m = re.match(r"^\s*(\d+)\s+(.*)$", line)
    if not m:
        return None
    n, rest = int(m.group(1)), m.group(2)
    ip = None
    # the hop address is the last IPv4 / IPv6 token on the line (tracert) or the first (traceroute); with -n / -d
    # there is exactly one, so either works.
    found = _IPV4.findall(rest)
    if found:
        ip = found[-1]
    else:
        v6 = re.findall(r"\b([0-9a-fA-F:]{3,39})\b", rest)
        v6 = [a for a in v6 if ":" in a]
        ip = v6[-1] if v6 else None
    rtts = [0.5 if r.startswith("<") else float(r) for r in _RTT.findall(rest)]
    return {"hop": n, "ip": ip, "rtt_ms": round(min(rtts), 2) if rtts and ip else None, "host": None}


def parse_traceroute(text: str) -> list[dict]:
    """Parse `traceroute -n` (Linux/macOS) or `tracert -d` (Windows) output into hop dicts."""
    hops, seen = [], set()
    for line in text.splitlines():
        hop = _hop_from_line(line)
        if hop and hop["hop"] not in seen:
            seen.add(hop["hop"])
            hops.append(hop)
    return hops


def _native_traceroute(ip: str, max_hops: int, per_hop: float) -> list[dict] | None:
    """UDP probes with rising TTL, ICMP replies read from a raw socket. Linux + root, IPv4 only."""
    if sys.platform != "linux" or ":" in ip or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return None
    try:
        recv = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError:
        return None
    hops = []
    try:
        for ttl in range(1, max_hops + 1):
            port = 33434 + ttl
            send = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            send.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            hop = {"hop": ttl, "ip": None, "rtt_ms": None, "host": None}
            start = time.monotonic()
            try:
                send.sendto(b"netscan", (ip, port))
                while True:
                    left = per_hop - (time.monotonic() - start)
                    if left <= 0:
                        break
                    recv.settimeout(left)
                    try:
                        pkt, addr = recv.recvfrom(1024)
                    except socket.timeout:
                        break
                    ihl = (pkt[0] & 0x0F) * 4
                    if len(pkt) < ihl + 8 or pkt[ihl] not in (3, 11):
                        continue
                    inner = pkt[ihl + 8:]
                    if len(inner) < 24 or (inner[0] & 0x0F) < 5:
                        continue
                    iihl = (inner[0] & 0x0F) * 4
                    if len(inner) < iihl + 4:
                        continue
                    dport = struct.unpack("!H", inner[iihl + 2:iihl + 4])[0]
                    if dport != port:
                        continue
                    hop["ip"], hop["rtt_ms"] = addr[0], round((time.monotonic() - start) * 1000, 2)
                    break
            finally:
                send.close()
            hops.append(hop)
            if hop["ip"] == ip:
                break
    finally:
        recv.close()
    return hops


def run_traceroute(ip: str, max_hops: int = 20, per_hop: float = 1.0) -> tuple[list[dict], str]:
    """Blocking. Returns (hops, how). hops is [] when nothing worked; how names the method or the reason."""
    if ":" in ip:
        v6 = True
    else:
        v6 = False
    budget = max_hops * (per_hop + 0.5) + 10
    cmd = None
    if sys.platform.startswith("win"):
        exe = shutil.which("tracert")
        if exe:
            cmd = [exe, "-d", "-h", str(max_hops), "-w", str(int(per_hop * 1000))] + (["-6"] if v6 else []) + [ip]
    else:
        exe = shutil.which("traceroute")
        if exe:
            cmd = [exe, "-n", "-q", "1", "-w", str(max(1, int(per_hop))), "-m", str(max_hops)] + (["-6"] if v6 else []) + [ip]
    if cmd:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=budget,
                                 errors="replace").stdout
            hops = parse_traceroute(out)
            if hops:
                return hops, os.path.basename(cmd[0])
        except (OSError, subprocess.SubprocessError):
            pass
    native = _native_traceroute(ip, max_hops, per_hop)
    if native is not None:
        return native, "native"
    return [], "no traceroute tool found (install traceroute, or run as root on Linux)"


async def trace(ip: str, max_hops: int = 20, per_hop: float = 1.0, resolve=None) -> dict:
    """Async wrapper: runs traceroute in a thread and resolves hop hostnames. `resolve` is an async ip->name fn."""
    hops, how = await asyncio.to_thread(run_traceroute, ip, max_hops, per_hop)
    if resolve and hops:
        async def one(h):
            if h["ip"]:
                try:
                    h["host"] = await asyncio.wait_for(resolve(h["ip"]), 2.0)
                except Exception:
                    h["host"] = None
        await asyncio.gather(*(one(h) for h in hops))
    reached = bool(hops) and hops[-1]["ip"] == ip
    return {"method": how, "hops": hops, "reached": reached}


def compress_hops(hops: list[dict]) -> list[dict]:
    """Collapse runs of silent hops into one entry {"silent": n}."""
    out: list[dict] = []
    for h in hops:
        if h["ip"] is None:
            if out and out[-1].get("silent"):
                out[-1]["silent"] += 1
                out[-1]["last"] = h["hop"]
            else:
                out.append({"silent": 1, "first": h["hop"], "last": h["hop"]})
        else:
            out.append(h)
    return out


# ------------------------------------------------------------------ ping TTL (OS guess without root)
def ping_ttl(ip: str, timeout: float = 2.0) -> int | None:
    exe = shutil.which("ping")
    if not exe:
        return None
    if sys.platform.startswith("win"):
        cmd = [exe, "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif sys.platform == "darwin":
        cmd = [exe, "-c", "1", "-W", str(int(timeout * 1000)), ip]
    else:
        cmd = [exe, "-c", "1", "-W", str(max(1, int(timeout))), ip]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3, errors="replace").stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"ttl[=:]\s*(\d+)", out, re.I)
    return int(m.group(1)) if m else None
