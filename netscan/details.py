"""Per-service details collected under -sC: web title / redirects / methods / robots.txt / technologies,
TLS certificate + protocol versions + HTTP/2, SMTP capabilities."""
from __future__ import annotations

import asyncio
import re
import ssl
import warnings
from urllib.parse import urlsplit

from .checks import _f
from .detect import _client_ctx, _close, _connect, _read, _read_until_idle, http_probe
from .models import Finding

RISKY_METHODS = {"TRACE": (4.3, "TRACE enables cross-site tracing"), "PUT": (6.5, "PUT may allow file upload"),
                 "DELETE": (5.3, "DELETE may allow file removal"), "CONNECT": (4.3, "CONNECT may allow proxying"),
                 "PROPFIND": (3.7, "WebDAV enabled"), "MKCOL": (5.3, "WebDAV write methods enabled")}

# (label, where, regex): where = headers | body | cookies
TECH_SIGS = [
    ("WordPress", "body", r"/wp-(?:content|includes)/|name=\"generator\" content=\"WordPress"),
    ("Joomla", "body", r"content=\"Joomla|/media/jui/|/components/com_"),
    ("Drupal", "body", r"content=\"Drupal|/sites/default/files|Drupal\.settings"),
    ("jQuery", "body", r"jquery[-.\d]*(?:\.min)?\.js"),
    ("Bootstrap", "body", r"bootstrap(?:\.min)?\.(?:css|js)"),
    ("React", "body", r"data-reactroot|react(?:-dom)?(?:\.production)?\.min\.js|__NEXT_DATA__"),
    ("Angular", "body", r"ng-version=|<app-root"),
    ("Vue.js", "body", r"vue(?:\.min)?\.js|data-v-[0-9a-f]{6}"),
    ("phpMyAdmin", "body", r"phpMyAdmin"),
    ("Grafana", "body", r"<title>Grafana"),
    ("Jenkins", "headers", r"x-jenkins"),
    ("PHP", "headers", r"x-powered-by:\s*php"),
    ("ASP.NET", "headers", r"x-aspnet-version|x-powered-by:\s*asp\.net"),
    ("Express (Node.js)", "headers", r"x-powered-by:\s*express"),
    ("Cloudflare", "headers", r"cf-ray|server:\s*cloudflare"),
    ("Varnish cache", "headers", r"x-varnish|via:.*varnish"),
    ("AWS CloudFront", "headers", r"x-amz-cf-id|via:.*cloudfront"),
    ("AWS S3", "headers", r"x-amz-request-id|server:\s*amazons3"),
    ("Drupal (header)", "headers", r"x-drupal-cache|x-generator:\s*drupal"),
    ("PHP session", "cookies", r"PHPSESSID"),
    ("Java servlet session", "cookies", r"JSESSIONID"),
    ("ASP.NET session", "cookies", r"ASP\.NET_SessionId"),
    ("Django", "cookies", r"csrftoken|django"),
]


def detect_tech(http: dict) -> list[str]:
    headers_txt = "\n".join(f"{k}: {v}" for k, v in http["headers"].items())
    body = http.get("body_sample", "")
    cookies = " ".join(http.get("cookies", []))
    found = []
    for label, where, rx in TECH_SIGS:
        text = {"headers": headers_txt, "body": body, "cookies": cookies}[where]
        if re.search(rx, text, re.I) and label.split(" (")[0] not in found:
            found.append(label.split(" (")[0])
    return found


def robots_entries(body: str, limit: int = 8) -> list[str]:
    out = []
    for line in body.splitlines():
        m = re.match(r"\s*(?:dis)?allow\s*:\s*(\S+)", line, re.I)
        if m and m.group(1) != "/" and m.group(1) not in out:
            out.append(m.group(1))
    return out[:limit]


def redirect_target(location: str, scheme: str, ip: str, host: str | None) -> tuple[str, str, str | None] | None:
    """Decide whether to follow a redirect. Returns (path, host_header, None) to follow, or None.
    Only same-scheme redirects that stay on this target (relative, or naming its IP / hostname) are followed."""
    u = urlsplit(location)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    if not u.scheme and not u.netloc:
        return path if path.startswith("/") else "/" + path, host or ip, None
    names = {ip, (host or "").lower()} - {""}
    if u.scheme == scheme and (u.hostname or "").lower() in names:
        return path, u.netloc, None
    return None


async def web_details(ip: str, port: int, entry_http: dict, tls: bool, host: str | None, timeout: float) -> tuple[dict, list[Finding]]:
    d: dict = {}
    findings: list[Finding] = []
    scheme = "https" if tls else "http"
    http = entry_http
    chain: list[str] = []
    current_host = host
    hops = 0
    while http and 300 <= http["status"] < 400 and http["headers"].get("location") and hops < 3:
        loc = http["headers"]["location"]
        target = redirect_target(loc, scheme, ip, current_host)
        if not target:
            chain.append(f"{http['status']} -> {loc} (not followed: leaves this target)")
            break
        path, current_host = target[0], target[1]
        chain.append(f"{http['status']} -> {loc}")
        info = await http_probe(ip, port, timeout, tls, current_host, path)
        if not info or not info.http:
            chain.append("redirect target did not answer")
            break
        http = info.http
        hops += 1
    if chain:
        d["redirects"] = chain
    if http:
        d["title"] = http.get("title")
        d["status"] = http["status"]
        tech = detect_tech(http)
        if tech:
            d["tech"] = tech

    opt = await http_probe(ip, port, timeout, tls, host, "/", "OPTIONS")
    if opt and opt.http:
        allow = opt.http["headers"].get("allow") or opt.http["headers"].get("public")
        if allow:
            methods = sorted({m.strip().upper() for m in allow.split(",") if m.strip()})
            d["methods"] = methods
            risky = [m for m in methods if m in RISKY_METHODS]
            if risky:
                top = max(RISKY_METHODS[m][0] for m in risky)
                findings.append(_f("http-risky-methods", "Risky HTTP methods enabled: " + ", ".join(risky), top,
                                   "web", port, detail="; ".join(RISKY_METHODS[m][1] for m in risky),
                                   fix="Disable methods the application does not need"))
    rb = await http_probe(ip, port, timeout, tls, host, "/robots.txt")
    if rb and rb.http and rb.http["status"] == 200 and re.search(r"disallow|allow|user-agent", rb.http["body_sample"], re.I):
        entries = robots_entries(rb.http["body_sample"])
        if entries:
            d["robots"] = entries
    return d, findings


# ----------------------------------------------------------------------- TLS

async def tls_versions(ip: str, port: int, timeout: float, host: str | None) -> list[str]:
    supported = []
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                      ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
        ctx = _client_ctx()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ctx.maximum_version = ver
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host, ssl_handshake_timeout=timeout),
                timeout * 2)
        except (OSError, ssl.SSLError, asyncio.TimeoutError, ValueError):
            continue
        await _close(writer)
        supported.append(name)
    return supported


async def alpn_protocol(ip: str, port: int, timeout: float, host: str | None) -> str | None:
    ctx = _client_ctx()
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host, ssl_handshake_timeout=timeout),
            timeout * 2)
    except (OSError, ssl.SSLError, asyncio.TimeoutError, NotImplementedError):
        return None
    try:
        obj = writer.get_extra_info("ssl_object")
        return obj.selected_alpn_protocol() if obj else None
    finally:
        await _close(writer)


async def tls_details(ip: str, port: int, is_http: bool, timeout: float, host: str | None) -> tuple[dict, list[Finding]]:
    d: dict = {}
    findings: list[Finding] = []
    versions = await tls_versions(ip, port, timeout, host)
    if versions:
        d["tls_versions"] = versions
    legacy = [v for v in versions if v in ("TLSv1.0", "TLSv1.1")]
    if legacy:
        findings.append(_f("tls-legacy-accepted", "Server accepts deprecated TLS versions: " +
                           ", ".join(v.replace("v1.0", "v1") for v in legacy), 5.3,
                           "crypto", port, fix="Set the minimum protocol to TLS 1.2"))
    if is_http:
        alpn = await alpn_protocol(ip, port, timeout, host)
        if alpn:
            d["alpn"] = alpn
    return d, findings


# ----------------------------------------------------------------------- SMTP

def parse_ehlo(text: str) -> list[str]:
    caps = []
    for line in text.splitlines():
        m = re.match(r"250[- ](.+)", line.strip())
        if m:
            caps.append(m.group(1).strip())
    return caps[1:] if len(caps) > 1 else caps          # first line is the greeting / hostname


async def smtp_details(ip: str, port: int, timeout: float) -> tuple[dict, list[Finding]]:
    d: dict = {}
    findings: list[Finding] = []
    try:
        reader, writer = await _connect(ip, port, timeout)
    except (OSError, asyncio.TimeoutError):
        return d, findings
    try:
        await _read(reader, 1024, 1.5)                  # greeting
        writer.write(b"EHLO netscan.local\r\n")
        await writer.drain()
        reply = (await _read_until_idle(reader, 4096, 0.8)).decode("latin-1", "replace")
        writer.write(b"QUIT\r\n")
    except (OSError, ssl.SSLError):
        return d, findings
    finally:
        await _close(writer)
    caps = parse_ehlo(reply)
    if caps:
        d["smtp_capabilities"] = caps
        names = {c.split()[0].upper() for c in caps}
        if "STARTTLS" not in names:
            findings.append(_f("smtp-no-starttls", "SMTP server does not offer STARTTLS (mail travels unencrypted)",
                               3.7, "crypto", port, fix="Enable STARTTLS with a valid certificate"))
        if "VRFY" in names or "EXPN" in names:
            findings.append(_f("smtp-user-enum", "SMTP advertises VRFY/EXPN (user enumeration)", 3.1,
                               "misconfig", port, fix="Disable VRFY and EXPN"))
    return d, findings


# ----------------------------------------------------------------------- entry point

async def collect(ip: str, port: int, info, timeout: float, host: str | None) -> tuple[dict, list[Finding]]:
    """Gather -sC details for one open TCP port. Never raises."""
    details: dict = {}
    findings: list[Finding] = []
    try:
        if info.http:
            d, f = await web_details(ip, port, info.http, info.tls, host, timeout)
            details.update(d)
            findings += f
        if info.tls:
            d, f = await tls_details(ip, port, bool(info.http), timeout, host)
            details.update(d)
            findings += f
        if info.service == "smtp" and not info.tls:
            d, f = await smtp_details(ip, port, timeout)
            details.update(d)
            findings += f
    except Exception as exc:          # a broken probe must not abort the scan
        details["error"] = f"{type(exc).__name__}: {exc}"
    return details, findings
