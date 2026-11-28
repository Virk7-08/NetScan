"""Service and version detection: banner grab, protocol probes, TLS and HTTP fingerprinting."""
from __future__ import annotations

import asyncio
import json
import re
import ssl
import struct

from . import sshkex, tlsinfo
from .fingerprint import ServiceInfo, identify_banner, identify_http, parse_http
from .ports import service_name

TLS_PORTS = {443, 465, 636, 853, 989, 990, 993, 995, 2376, 5986, 6443, 8443, 9443}
HTTP_PORTS = {80, 81, 3000, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8888, 9000, 9090,
              9200, 10000, 15672, 2375, 5985}
USER_AGENT = "Mozilla/5.0 (compatible; netscan/1.0)"


def _client_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")   # let us talk to old servers; we are fingerprinting
    except ssl.SSLError:
        pass
    return ctx


async def _read(reader: asyncio.StreamReader, n: int = 4096, timeout: float = 1.5) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(n), timeout)
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return b""


async def _read_until_idle(reader, limit: int = 16384, timeout: float = 1.5) -> bytes:
    buf = b""
    while len(buf) < limit:
        chunk = await _read(reader, limit - len(buf), timeout)
        if not chunk:
            break
        buf += chunk
    return buf


async def _close(writer) -> None:
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 1.0)
    except Exception:
        pass


async def _connect(ip: str, port: int, timeout: float, tls: bool = False, sni: str | None = None):
    kw = {"ssl": _client_ctx(), "server_hostname": sni, "ssl_handshake_timeout": timeout} if tls else {}
    return await asyncio.wait_for(asyncio.open_connection(ip, port, **kw), timeout + (timeout if tls else 0))


def _tls_details(writer) -> dict:
    obj = writer.get_extra_info("ssl_object")
    info: dict = {}
    if obj is None:
        return info
    cipher = obj.cipher()
    info["protocol"] = obj.version()
    info["cipher"] = cipher[0] if cipher else None
    info["cipher_bits"] = cipher[2] if cipher else None
    der = obj.getpeercert(binary_form=True)
    if der:
        try:
            info["cert"] = tlsinfo.parse_certificate(der)
        except (tlsinfo.DerError, ValueError, IndexError):
            info["cert"] = None
    return info


# ----------------------------------------------------------------------- probes

async def http_probe(ip: str, port: int, timeout: float, tls: bool, host: str | None,
                     path: str = "/", method: str = "GET") -> ServiceInfo | None:
    try:
        reader, writer = await _connect(ip, port, timeout, tls, host if tls else None)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    try:
        tls_info = _tls_details(writer) if tls else None
        req = (f"{method} {path} HTTP/1.1\r\nHost: {host or ip}\r\nUser-Agent: {USER_AGENT}\r\n"
               f"Accept: */*\r\nConnection: close\r\n\r\n")
        writer.write(req.encode())
        await writer.drain()
        raw = await _read(reader, 16384, min(timeout, 1.5))
        if not raw.startswith(b"HTTP/"):
            return None                       # not HTTP: Redis & co. answer with an error and keep the socket open
        raw += await _read_until_idle(reader, 16384 - len(raw), 1.0)
    except (OSError, ssl.SSLError):
        return None
    finally:
        await _close(writer)
    http = parse_http(raw)
    if not http:
        return None
    info = identify_http(http)
    info.tls, info.tls_info = tls, tls_info
    if tls:
        info.service = "https"
    _refine_json_services(info, http)
    return info


def _refine_json_services(info: ServiceInfo, http: dict) -> None:
    body = http.get("body_sample", "")
    if '"tagline"' in body and "You Know, for Search" in body:
        m = re.search(r'"number"\s*:\s*"([\w.\-]+)"', body)
        info.service, info.product, info.confidence = "elasticsearch", "elasticsearch", "high"
        info.version = m.group(1) if m else None
        if info.version:
            info.add_component("elasticsearch", info.version)
        if http["status"] == 200:
            info.auth = "none"
    elif '"ApiVersion"' in body and '"GoVersion"' in body:
        m = re.search(r'"Version"\s*:\s*"([\d.]+)"', body)
        info.service, info.product, info.confidence = "docker", "docker", "high"
        info.version = m.group(1) if m else None
        if info.version:
            info.add_component("docker", info.version)
        info.auth = "none"
    elif http["headers"].get("www-authenticate") or http["status"] in (401, 403):
        info.auth = "required"


async def tls_only_probe(ip: str, port: int, timeout: float, host: str | None) -> ServiceInfo | None:
    """Handshake succeeded but the service may not be HTTP (SMTPS, IMAPS, LDAPS...)."""
    try:
        reader, writer = await _connect(ip, port, timeout, True, host)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return None
    try:
        info = ServiceInfo(service_name(port), tls=True, confidence="medium", tls_info=_tls_details(writer))
        data = await _read(reader, 2048, 1.2)
        banner = identify_banner(data, port) if data else None
        if banner:
            banner.tls, banner.tls_info = True, info.tls_info
            return banner
        return info
    finally:
        await _close(writer)


async def _send_recv(ip: str, port: int, payload: bytes, timeout: float, limit: int = 4096) -> bytes:
    try:
        reader, writer = await _connect(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return b""
    try:
        writer.write(payload)
        await writer.drain()
        return await _read(reader, limit, min(timeout, 2.0))
    except OSError:
        return b""
    finally:
        await _close(writer)


async def redis_probe(ip: str, port: int, timeout: float) -> ServiceInfo | None:
    try:
        reader, writer = await _connect(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        writer.write(b"PING\r\n")
        await writer.drain()
        resp = await _read(reader, 512, 1.5)
        if resp.startswith(b"+PONG"):
            info = ServiceInfo("redis", "redis", confidence="medium", auth="none", banner="+PONG")
            writer.write(b"INFO server\r\n")
            await writer.drain()
            body = await _read(reader, 4096, 1.5)
            m = re.search(rb"redis_version:([\d.]+)", body)
            if m:
                info.version, info.confidence = m.group(1).decode(), "high"
                info.add_component("redis", info.version)
            m = re.search(rb"os:([^\r\n]+)", body)
            if m:
                info.absorb_text(m.group(1).decode("latin-1"))
                info.extra = m.group(1).decode("latin-1")
            return info
        if re.match(rb"-(NOAUTH|DENIED|ERR .*(auth|AUTH))", resp):
            return ServiceInfo("redis", "redis", confidence="medium", auth="required",
                               banner=resp.decode("latin-1").strip()[:80])
    except OSError:
        pass
    finally:
        await _close(writer)
    return None


async def memcached_probe(ip: str, port: int, timeout: float) -> ServiceInfo | None:
    resp = await _send_recv(ip, port, b"version\r\n", timeout, 256)
    m = re.match(rb"VERSION ([\d.]+)", resp)
    if not m:
        return None
    info = ServiceInfo("memcached", "memcached", m.group(1).decode(), banner=resp.decode().strip(),
                       confidence="high", auth="none")
    info.add_component("memcached", info.version)
    return info


def _mongo_ismaster() -> bytes:
    doc = b"\x10ismaster\x00" + struct.pack("<i", 1)
    bson = struct.pack("<i", len(doc) + 5) + doc + b"\x00"
    body = struct.pack("<i", 0) + b"admin.$cmd\x00" + struct.pack("<ii", 0, -1) + bson
    return struct.pack("<iiii", 16 + len(body), 1, 0, 2004) + body


async def mongo_probe(ip: str, port: int, timeout: float) -> ServiceInfo | None:
    resp = await _send_recv(ip, port, _mongo_ismaster(), timeout, 2048)
    if len(resp) > 16 and struct.unpack("<i", resp[12:16])[0] == 1 and b"ismaster" in resp.lower():
        return ServiceInfo("mongodb", "mongodb", confidence="medium", banner="isMaster reply",
                           notes=["answers wire-protocol handshake without credentials; "
                                  "authorization state not verified"])
    return None


async def vnc_security(ip: str, port: int, timeout: float, banner: ServiceInfo) -> None:
    """RFB handshake: security type 1 means 'None' (no password)."""
    try:
        reader, writer = await _connect(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return
    try:
        hello = await _read(reader, 12, 1.5)
        if not hello.startswith(b"RFB "):
            return
        writer.write(b"RFB 003.008\n")
        await writer.drain()
        head = await _read(reader, 1, 1.5)
        if not head or head[0] == 0:
            return
        types = list(await _read(reader, head[0], 1.5))
        banner.notes.append(f"vnc security types: {types}")
        banner.auth = "none" if 1 in types else "required"
    except OSError:
        pass
    finally:
        await _close(writer)


async def ssh_kex(ip: str, port: int, timeout: float, first: bytes, info: ServiceInfo) -> None:
    """Complete the SSH banner exchange and read the server's KEXINIT."""
    try:
        reader, writer = await _connect(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return
    try:
        buf = await _read(reader, 4096, 1.5)
        writer.write(b"SSH-2.0-netscan_1.0\r\n")
        await writer.drain()
        nl = buf.find(b"\n")
        buf = buf[nl + 1:] if nl >= 0 else b""
        for _ in range(8):
            if sshkex.packet_complete(buf):
                break
            more = await _read(reader, 4096, 1.5)
            if not more:
                break
            buf += more
        kex = sshkex.parse_kexinit(buf)
        if kex:
            info.ssh = kex
    except OSError:
        pass
    finally:
        await _close(writer)


# ----------------------------------------------------------------------- driver

async def detect_service(ip: str, port: int, timeout: float = 3.0, host: str | None = None,
                         light: bool = False) -> ServiceInfo:
    """Identify the service on an open TCP port. Always returns a ServiceInfo (possibly a guess)."""
    guess = service_name(port)

    # 1. server-first banner (SSH, FTP, SMTP, MySQL...). HTTP/TLS ports are client-first: do not wait long.
    banner_data = b""
    wait = 0.4 if (port in TLS_PORTS or port in HTTP_PORTS) else 1.2
    try:
        reader, writer = await _connect(ip, port, timeout)
        banner_data = await _read(reader, 4096, wait)
        await _close(writer)
    except (OSError, asyncio.TimeoutError):
        pass
    info = identify_banner(banner_data, port) if banner_data else None
    if info:
        if info.service == "ssh":
            await ssh_kex(ip, port, timeout, banner_data, info)
        elif info.service == "vnc":
            await vnc_security(ip, port, timeout, info)
        return info

    # 2. active probes. Cheap plaintext probes fail fast; a TLS handshake against a silent plaintext
    #    service can stall until its timeout, so on non-TLS ports it goes last.
    path = "/version" if port in (2375, 2376) else "/"
    if port in TLS_PORTS:
        info = await http_probe(ip, port, timeout, True, host, path) or await tls_only_probe(ip, port, timeout, host)
        if info:
            return info
    info = await http_probe(ip, port, timeout, False, host, path)
    if info:
        return info
    if not light:
        for probe in (redis_probe, memcached_probe, mongo_probe):
            info = await probe(ip, port, timeout)
            if info:
                return info
    if port not in TLS_PORTS:
        info = await http_probe(ip, port, timeout, True, host, path) or await tls_only_probe(ip, port, timeout, host)
        if info:
            return info

    # 3. fall back to the IANA-style name for the port
    fallback = ServiceInfo(guess, confidence="low")
    if banner_data:
        fallback.banner = banner_data.decode("latin-1", "replace").strip()[:120]
    return fallback
