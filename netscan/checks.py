"""Misconfiguration, exposure, TLS and HTTP hygiene checks.

Passive checks only reuse data the detection phase already collected. Active checks (--checks)
send a few additional, non-destructive requests: anonymous FTP login, legacy TLS handshakes,
and well-known sensitive web paths. Nothing here attempts exploitation or brute forcing.
"""
from __future__ import annotations

import asyncio
import re
import ssl
import warnings

from . import sshkex
from .detect import _client_ctx, _close, _connect, _read, http_probe
from .fingerprint import ServiceInfo
from .models import Finding

EXPOSURE = {  # service -> (score, title, fix)
    "telnet": (7.5, "Telnet exposed: credentials and sessions travel in cleartext", "Disable telnet; use SSH"),
    "microsoft-ds": (6.5, "SMB exposed to the network", "Block 445 at the perimeter; restrict to trusted hosts"),
    "netbios-ssn": (5.3, "NetBIOS session service exposed", "Block 139 at the perimeter"),
    "ms-wbt-server": (5.9, "RDP exposed to the network", "Put RDP behind a VPN / gateway; enforce NLA and MFA"),
    "vnc": (5.0, "VNC exposed to the network", "Tunnel VNC through SSH or a VPN"),
    "mysql": (5.3, "MySQL/MariaDB reachable from the network", "Bind to localhost or firewall port 3306"),
    "mariadb": (5.3, "MariaDB reachable from the network", "Bind to localhost or firewall port 3306"),
    "postgresql": (5.3, "PostgreSQL reachable from the network", "Restrict listen_addresses / pg_hba.conf"),
    "ms-sql-s": (5.3, "Microsoft SQL Server reachable from the network", "Firewall port 1433"),
    "oracle": (5.3, "Oracle listener reachable from the network", "Firewall port 1521"),
    "rpcbind": (5.3, "rpcbind/portmapper exposed (information disclosure, amplification)", "Firewall port 111"),
    "nfs": (5.3, "NFS exposed to the network", "Restrict exports and firewall port 2049"),
    "ajp13": (5.3, "AJP connector exposed (Tomcat 'Ghostcat' attack surface)", "Disable AJP or bind to localhost"),
    "rsync": (5.3, "rsync daemon exposed", "Require authentication and restrict modules"),
    "ipmi": (6.5, "IPMI/BMC exposed (RAKP hash disclosure, weak auth)", "Isolate BMCs on a management network"),
    "tftp": (6.5, "TFTP exposed (unauthenticated file transfer)", "Disable TFTP or restrict by ACL"),
    "docker": (7.5, "Docker daemon API exposed", "Never expose 2375/2376 without mutual TLS"),
    "ldap": (4.3, "LDAP exposed in cleartext", "Use LDAPS/StartTLS and restrict access"),
}

_SEC_HEADERS = {
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options / CSP frame-ancestors",
    "content-security-policy": "Content-Security-Policy",
}
_DEFAULT_PAGES = re.compile(
    r"welcome to nginx|apache2? .*default page|test page for the apache|iis windows server|"
    r"it works!|default web site page|tomcat.*(?:welcome|setup)", re.I)
_SENSITIVE_PATHS = [  # path, validator(body, status) -> bool, id, title, score
    ("/.git/HEAD", lambda b, s: s == 200 and b.lstrip().startswith("ref: refs/"),
     "web-git-exposed", "Git repository exposed (/.git/HEAD readable): source code and secrets may be downloadable", 7.5),
    ("/.env", lambda b, s: s == 200 and re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+", b) is not None,
     "web-env-exposed", "Environment file exposed (/.env readable): likely contains credentials", 8.6),
    ("/server-status", lambda b, s: s == 200 and "Apache Server Status" in b,
     "web-server-status", "Apache /server-status exposed to unauthenticated clients", 5.3),
    ("/phpinfo.php", lambda b, s: s == 200 and "PHP Version" in b,
     "web-phpinfo", "phpinfo() page exposed (discloses configuration and paths)", 5.3),
    ("/console", lambda b, s: s == 200 and "Werkzeug" in b and "console" in b.lower(),
     "werkzeug-debugger", "Werkzeug interactive debugger console reachable (code execution if PIN is obtained)", 7.5),
]


def _f(fid: str, title: str, score: float, category: str, port: int | None, detail: str = "",
       fix: str = "", proto: str = "tcp", confidence: str = "high", cve: str | None = None) -> Finding:
    return Finding(id=fid, title=title, score=score, category=category, detail=detail, port=port,
                   proto=proto, fix=fix, confidence=confidence, source="check", cve=cve)


# ----------------------------------------------------------------------- passive checks

def passive_checks(port: int, info: ServiceInfo) -> list[Finding]:
    out: list[Finding] = []
    svc = info.service
    if svc in EXPOSURE and info.auth != "none":
        score, title, fix = EXPOSURE[svc]
        out.append(_f(f"exposed-{svc}", title, score, "exposure", port, fix=fix))
    if info.auth == "none":
        table = {
            "redis": (9.8, "Redis accepts commands without authentication (data theft; often remote code execution)",
                      "Set requirepass / ACLs, bind to localhost, enable protected-mode"),
            "memcached": (7.5, "memcached accessible without authentication", "Bind to localhost / firewall; use SASL"),
            "elasticsearch": (9.1, "Elasticsearch API open without authentication", "Enable security (auth + TLS) and firewall 9200"),
            "docker": (10.0, "Docker API open without authentication: equals root on the host", "Remove tcp listener or require mutual TLS"),
            "vnc": (9.8, "VNC server offers no authentication", "Enable VNC authentication or tunnel via SSH"),
        }
        if svc in table:
            score, title, fix = table[svc]
            out.append(_f(f"{svc}-no-auth", title, score, "misconfig", port, fix=fix))
    if svc == "mongodb":
        out.append(_f("mongodb-exposed", "MongoDB answers the wire protocol from the network (verify authorization is enabled)",
                      6.5, "exposure", port, confidence="medium", fix="Enable authorization; bind to localhost / firewall 27017"))
    if info.ssh:
        for item in sshkex.assess(info.ssh):
            cve = item["id"] if item["id"].startswith("CVE-") else None
            out.append(_f(item["id"], item["title"], item["score"], "cve" if cve else "crypto", port,
                          detail=item["detail"], fix=item["fix"], cve=cve, confidence="medium" if cve else "high"))
    if info.tls_info:
        out.extend(_tls_findings(port, info.tls_info))
    if info.http:
        out.extend(_http_findings(port, info))
    return out


def _tls_findings(port: int, t: dict) -> list[Finding]:
    out: list[Finding] = []
    if t.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(_f("tls-legacy-protocol", f"Server negotiated deprecated protocol {t['protocol']}", 5.3,
                      "crypto", port, fix="Require TLS 1.2 or newer"))
    cipher = t.get("cipher") or ""
    if re.search(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5|anon", cipher, re.I):
        out.append(_f("tls-weak-cipher", f"Weak TLS cipher negotiated: {cipher}", 5.9, "crypto", port,
                      fix="Disable legacy cipher suites"))
    c = t.get("cert")
    if not c:
        return out
    cn = c["subject"].get("CN", "?")
    if c["expired"]:
        out.append(_f("tls-cert-expired", f"TLS certificate expired on {c['not_after'][:10]} (CN={cn})", 5.3,
                      "crypto", port, fix="Renew the certificate"))
    elif c["not_yet_valid"]:
        out.append(_f("tls-cert-not-yet-valid", f"TLS certificate not valid until {c['not_before'][:10]}", 4.3,
                      "crypto", port))
    elif c["days_left"] < 14:
        out.append(_f("tls-cert-expiring", f"TLS certificate expires in {c['days_left']} days (CN={cn})", 3.1,
                      "crypto", port, fix="Renew the certificate"))
    if c["self_signed"]:
        out.append(_f("tls-self-signed", f"Self-signed TLS certificate (CN={cn}): clients cannot verify the server",
                      3.1, "crypto", port))
    if c["weak_sig"]:
        out.append(_f("tls-weak-signature", f"Certificate signed with weak algorithm {c['sig_alg']}", 5.3,
                      "crypto", port, fix="Reissue with SHA-256 or better"))
    if c["key_type"] == "RSA" and 0 < c["key_bits"] < 2048:
        out.append(_f("tls-weak-key", f"Certificate uses a {c['key_bits']}-bit RSA key", 5.9, "crypto", port,
                      fix="Reissue with a 2048-bit or larger key"))
    return out


def _http_findings(port: int, info: ServiceInfo) -> list[Finding]:
    h, out = info.http, []
    headers = h["headers"]
    if h["status"] == 200 and "html" in headers.get("content-type", "").lower():   # skip JSON/API ports
        missing = [label for key, label in _SEC_HEADERS.items() if key not in headers]
        if "x-frame-options" not in headers and "frame-ancestors" in headers.get("content-security-policy", ""):
            missing = [m for m in missing if not m.startswith("X-Frame")]
        if info.tls and "strict-transport-security" not in headers:
            missing.insert(0, "Strict-Transport-Security")
        if missing:
            out.append(_f("web-missing-headers", "HTTP security headers missing: " + ", ".join(missing), 3.1,
                          "web", port, fix="Add the listed response headers"))
    weak = [c.split("=", 1)[0] for c in h["cookies"]
            if "httponly" not in c.lower() or (info.tls and "secure" not in c.lower())]
    if weak:
        out.append(_f("web-cookie-flags", "Cookies missing HttpOnly/Secure: " + ", ".join(weak[:5]), 3.1, "web", port,
                      fix="Set HttpOnly and Secure on session cookies"))
    title = h.get("title") or ""
    if title.lower().startswith("index of"):
        out.append(_f("web-dir-listing", f"Directory listing enabled ({title})", 5.3, "web", port,
                      fix="Disable autoindex / Options -Indexes"))
    if _DEFAULT_PAGES.search(title) or _DEFAULT_PAGES.search(h["body_sample"][:400]):
        out.append(_f("web-default-page", "Default web server page still served", 2.0, "web", port,
                      fix="Remove the default site or replace its content"))
    return out


# ----------------------------------------------------------------------- active checks

async def ftp_anonymous(ip: str, port: int, timeout: float) -> Finding | None:
    try:
        reader, writer = await _connect(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        await _read(reader, 1024, 2.0)
        writer.write(b"USER anonymous\r\n")
        await writer.drain()
        if not (await _read(reader, 512, 2.0)).startswith(b"331"):
            return None
        writer.write(b"PASS netscan@example.com\r\n")
        await writer.drain()
        if (await _read(reader, 512, 2.0)).startswith(b"230"):
            writer.write(b"QUIT\r\n")
            return _f("ftp-anonymous", "FTP allows anonymous login", 6.5, "misconfig", port,
                      fix="Disable anonymous access unless it is intentional and read-only")
    except OSError:
        pass
    finally:
        await _close(writer)
    return None


async def tls_legacy_versions(ip: str, port: int, timeout: float, host: str | None) -> list[Finding]:
    found = []
    for name, ver in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        ctx = _client_ctx()
        try:
            with warnings.catch_warnings():            # TLS 1.0/1.1 constants are deprecated; we test them on purpose
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ctx.maximum_version = ver
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host, ssl_handshake_timeout=timeout),
                timeout * 2)
        except (OSError, ssl.SSLError, asyncio.TimeoutError, ValueError):
            continue                       # rejected, or our OpenSSL cannot speak it: inconclusive
        await _close(writer)
        found.append(name)
    if found:
        return [_f("tls-legacy-accepted", "Server accepts deprecated TLS versions: " + ", ".join(found), 5.3,
                   "crypto", port, fix="Set the minimum protocol to TLS 1.2")]
    return []


async def web_paths(ip: str, port: int, timeout: float, tls: bool, host: str | None) -> list[Finding]:
    out = []
    for path, valid, fid, title, score in _SENSITIVE_PATHS:
        info = await http_probe(ip, port, timeout, tls, host, path)
        if info and info.http and valid(info.http["body_sample"], info.http["status"]):
            out.append(_f(fid, title, score, "web", port, detail=path,
                          fix="Remove the file / restrict access to it"))
    return out


async def active_checks(ip: str, port: int, info: ServiceInfo, timeout: float, host: str | None) -> list[Finding]:
    out: list[Finding] = []
    if info.service == "ftp":
        f = await ftp_anonymous(ip, port, timeout)
        if f:
            out.append(f)
    if info.http:
        out.extend(await web_paths(ip, port, timeout, info.tls, host))
    return out


# ----------------------------------------------------------------------- UDP

def udp_analyse(port: int, data: bytes | None) -> tuple[ServiceInfo, list[Finding]]:
    """Interpret a UDP reply: returns the service description and any findings."""
    from .ports import service_name
    info = ServiceInfo(service_name(port, "udp"), confidence="medium")
    out: list[Finding] = []
    data = data or b""
    if port == 161 and data[:1] == b"\x30" and b"public" in data[:24]:
        m = re.search(rb"\x2b\x06\x01\x02\x01\x01\x01\x00\x04([\x01-\x7f])", data)
        if m:
            start = m.end()
            info.banner = data[start:start + m.group(1)[0]].decode("latin-1", "replace")
            info.absorb_text(info.banner)
        info.service, info.auth = "snmp", "none"
        out.append(_f("snmp-public-community", "SNMP answers to the default 'public' community string", 7.5,
                      "misconfig", port, proto="udp", detail=info.banner[:120],
                      fix="Use SNMPv3 with authentication; change or remove default communities"))
    elif port == 53 and data:
        info.service = "domain"
        m = re.search(rb"dnsmasq-([\d.]+)", data)
        if m:
            info.product, info.version, info.confidence = "dnsmasq", m.group(1).decode(), "high"
            info.banner = f"dnsmasq-{info.version}"
    elif port == 123 and len(data) >= 48:
        info.service = "ntp"
    elif port == 1900 and b"HTTP/1.1 200" in data[:20]:
        info.service = "upnp"
        out.append(_f("exposed-upnp", "UPnP/SSDP responds to the network (device exposure, reflection abuse)", 5.3,
                      "exposure", port, proto="udp", fix="Disable UPnP on exposed interfaces"))
    elif port == 11211 and b"VERSION" in data:
        m = re.search(rb"VERSION ([\d.]+)", data)
        info.service, info.product = "memcached", "memcached"
        info.version = m.group(1).decode() if m else None
        out.append(_f("memcached-udp", "memcached answers over UDP (amplification reflector)", 7.5, "misconfig",
                      port, proto="udp", fix="Start memcached with -U 0 or firewall UDP 11211"))
    elif port in (69, 623) and data:
        svc = "tftp" if port == 69 else "ipmi"
        info.service = svc
        if svc in EXPOSURE:
            score, title, fix = EXPOSURE[svc]
            out.append(_f(f"exposed-{svc}", title, score, "exposure", port, proto="udp", fix=fix))
    elif port == 137 and data:
        info.service = "netbios-ns"
    return info, out
