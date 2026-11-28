"""Pure banner / response parsing: turns raw bytes into product + version information."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

DISTRO_RE = re.compile(
    r"ubuntu|debian|raspbian|\bel\d|centos|red ?hat|rhel|fedora|suse|amzn|alpine|freebsd|openbsd",
    re.I,
)
OS_HINTS = [
    (re.compile(r"ubuntu", re.I), "Ubuntu Linux"),
    (re.compile(r"debian|raspbian", re.I), "Debian Linux"),
    (re.compile(r"centos|red ?hat|rhel|fedora|\bel\d|amzn", re.I), "RHEL-family Linux"),
    (re.compile(r"suse", re.I), "SUSE Linux"),
    (re.compile(r"freebsd", re.I), "FreeBSD"),
    (re.compile(r"win32|win64|windows|microsoft|iis/", re.I), "Microsoft Windows"),
]


@dataclass
class ServiceInfo:
    service: str = "unknown"
    product: str | None = None
    version: str | None = None
    extra: str | None = None
    banner: str = ""
    tls: bool = False
    confidence: str = "low"          # low = port guess, medium = pattern, high = version seen
    http: dict | None = None
    components: list = field(default_factory=list)   # [{"product": .., "version": ..}]
    os_hints: list = field(default_factory=list)
    distro: bool = False             # vendor-packaged build: CVE fixes are often backported
    notes: list = field(default_factory=list)
    tls_info: dict | None = None
    auth: str | None = None          # "none" | "required" | None (unknown)
    ssh: dict | None = None          # parsed KEXINIT name-lists

    def add_component(self, product: str, version: str | None) -> None:
        item = {"product": product, "version": version}
        if item not in self.components:
            self.components.append(item)

    def absorb_text(self, text: str) -> None:
        """Pick up distro / OS hints from any free-form text (banner extras, Server header)."""
        if not text:
            return
        if DISTRO_RE.search(text):
            self.distro = True
        for rx, name in OS_HINTS:
            if rx.search(text) and name not in self.os_hints:
                self.os_hints.append(name)


# ----------------------------------------------------------------------- banners

def parse_mysql(data: bytes) -> ServiceInfo | None:
    if len(data) < 8 or data[3] != 0 or data[4] not in (0x0A, 0xFF):
        return None
    if data[4] == 0xFF:
        msg = data[7:].decode("latin-1", "replace")
        if "mysql" in msg.lower() or "mariadb" in msg.lower():
            return ServiceInfo("mysql", "mysql", banner=msg[:120], confidence="medium",
                               notes=["server refused connection from scanner host"])
        return None
    raw = data[5:].split(b"\x00", 1)[0].decode("latin-1", "replace")
    if not re.match(r"^\d+\.\d+", raw):
        return None
    info = ServiceInfo("mysql", banner=raw, confidence="high")
    if raw.startswith("5.5.5-"):          # MariaDB replication-compat prefix
        raw = raw[6:]
    m = re.match(r"(\d+(?:\.\d+)+)(?:-(.*))?", raw)
    info.version, info.extra = m.group(1), m.group(2)
    info.product = "mariadb" if "mariadb" in raw.lower() else "mysql"
    info.absorb_text(info.extra or "")
    return info


def identify_banner(data: bytes, port: int = 0) -> ServiceInfo | None:
    """Recognise server-first protocols (SSH, FTP, SMTP, POP3, IMAP, MySQL, VNC, Telnet)."""
    if not data:
        return None
    mysql = parse_mysql(data)
    if mysql:
        return mysql
    if data[:1] == b"\xff" and len(data) >= 3 and data[1] in (251, 252, 253, 254):
        return ServiceInfo("telnet", banner=data.decode("latin-1", "replace")[:80], confidence="medium")

    text = data.decode("latin-1", "replace")
    first = next((ln for ln in text.splitlines() if ln.strip()), "").strip()
    info = ServiceInfo(banner=first[:200])

    m = re.match(r"SSH-(\d\.\d+)-(\S+)(?:\s+(.*))?$", first)
    if m:
        proto, software, comment = m.groups()
        info.service, info.confidence = "ssh", "high"
        info.notes.append(f"ssh protocol {proto}")
        mo = re.match(r"OpenSSH_(\d+(?:\.\d+)*(?:p\d+)?)(.*)$", software)
        md = re.match(r"dropbear_?([\d.]+)?", software, re.I)
        if mo:
            info.product, info.version = "openssh", mo.group(1)
            info.extra = f"{mo.group(2).strip('-_ ')} {comment or ''}".strip() or None
        elif md:
            info.product, info.version = "dropbear", md.group(1)
        else:
            info.product = software.split("_")[0].lower()
            info.version = software.split("_", 1)[1] if "_" in software else None
            info.extra = comment
        info.absorb_text(f"{software} {comment or ''}")
        return info

    m = re.match(r"RFB (\d{3})\.(\d{3})", first)
    if m:
        info.service, info.product, info.confidence = "vnc", "vnc", "medium"
        info.version = f"{int(m.group(1))}.{int(m.group(2))}"
        return info

    if re.match(r"^220[ -]", first):
        if re.search(r"ESMTP|SMTP|mail", first, re.I) and port not in (21, 990, 2121):
            info.service, info.confidence = "smtp", "medium"
            for rx, prod in (
                (r"Exim ([\d.]+)", "exim"), (r"Sendmail ([\d.]+)", "sendmail"),
                (r"(Postfix)", "postfix"), (r"Microsoft ESMTP", "exchange"),
            ):
                ms = re.search(rx, text)
                if ms:
                    info.product = prod
                    info.version = ms.group(1) if ms.groups() and ms.group(1)[0].isdigit() else None
                    info.confidence = "high" if info.version else "medium"
                    break
        else:
            info.service, info.confidence = "ftp", "medium"
            for rx, prod in (
                (r"vsFTPd ([\d.]+)", "vsftpd"), (r"ProFTPD ([\d.]+\w*)", "proftpd"),
                (r"FileZilla Server (?:version )?([\d.]+)", "filezilla-server"),
                (r"(Pure-FTPd)", "pure-ftpd"), (r"(Microsoft FTP Service)", "microsoft-ftpd"),
            ):
                ms = re.search(rx, text, re.I)
                if ms:
                    info.product = prod
                    info.version = ms.group(1) if ms.group(1)[0].isdigit() else None
                    info.confidence = "high" if info.version else "medium"
                    break
        info.absorb_text(first)
        return info

    if re.match(r"^\+OK", first):
        info.service, info.confidence = "pop3", "medium"
        if "dovecot" in first.lower():
            info.product = "dovecot"
        return info
    if re.match(r"^\* OK", first):
        info.service, info.confidence = "imap", "medium"
        if "dovecot" in first.lower():
            info.product = "dovecot"
        return info
    return None


# ----------------------------------------------------------------------- HTTP

_SERVER_SIGS = [
    (re.compile(r"Apache Tomcat/(\d[\d.]*)"), "tomcat"),
    (re.compile(r"Apache-Coyote(?:/(\d[\d.]*))?"), "apache-coyote"),
    (re.compile(r"Apache(?:/(\d[\d.]*))?"), "apache"),
    (re.compile(r"nginx(?:/(\d[\d.]*))?", re.I), "nginx"),
    (re.compile(r"openresty(?:/(\d[\d.]*))?", re.I), "openresty"),
    (re.compile(r"Microsoft-IIS(?:/(\d[\d.]*))?"), "iis"),
    (re.compile(r"lighttpd(?:/(\d[\d.]*))?"), "lighttpd"),
    (re.compile(r"MiniServ(?:/(\d[\d.]*))?"), "webmin"),
    (re.compile(r"Jetty\(?(\d[\w.-]*)?"), "jetty"),
    (re.compile(r"gunicorn(?:/(\d[\d.]*))?"), "gunicorn"),
    (re.compile(r"Werkzeug(?:/(\d[\d.]*))?"), "werkzeug"),
    (re.compile(r"(Caddy)"), "caddy"),
    (re.compile(r"(Kestrel)"), "kestrel"),
    (re.compile(r"(cloudflare)", re.I), "cloudflare"),
]
_COMPONENT_SIGS = [
    (re.compile(r"OpenSSL/(\d[\w.]*)"), "openssl"),
    (re.compile(r"PHP/(\d[\w.]*)"), "php"),
    (re.compile(r"mod_ssl/(\d[\d.]*)"), "mod_ssl"),
]


def parse_http(raw: bytes) -> dict | None:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    m = re.match(r"HTTP/(\d\.\d) (\d{3})\s*(.*)", lines[0]) if lines else None
    if not m:
        return None
    headers: dict[str, str] = {}
    cookies: list[str] = []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            k = k.strip().lower()
            if k == "set-cookie":
                cookies.append(v.strip())
            headers[k] = v.strip()
    title = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return {
        "status": int(m.group(2)),
        "reason": m.group(3).strip(),
        "version": m.group(1),
        "headers": headers,
        "cookies": cookies,
        "title": re.sub(r"\s+", " ", title.group(1).decode("latin-1", "replace")).strip()[:120] if title else None,
        "body_sample": body[:2048].decode("latin-1", "replace"),
    }


def _server_extra(server: str) -> str | None:
    """Server header minus the product/version token: 'Apache/2.4.41 (Ubuntu)' -> 'Ubuntu'."""
    if not server:
        return None
    rest = re.sub(r"^\S+", "", server.strip(), count=1).strip()
    rest = re.sub(r"^\((.*)\)$", r"\1", rest) if rest.count("(") == 1 and rest.startswith("(") else rest
    return rest.strip() or None


def identify_http(http: dict) -> ServiceInfo:
    h = http["headers"]
    info = ServiceInfo("http", confidence="medium", http=http)
    server = h.get("server", "")
    info.banner = f"HTTP {http['status']} Server: {server}"[:200] if server else f"HTTP {http['status']}"
    haystack = f"{server} {http.get('title') or ''} {http['body_sample'][:600]}"

    for src in (server, haystack):
        for rx, prod in _SERVER_SIGS:
            m = rx.search(src)
            if m:
                info.product = prod
                info.version = m.group(1) if m.groups() and m.group(1) and m.group(1)[0].isdigit() else None
                break
        if info.product:
            break
    if info.product == "apache-coyote":            # Coyote's version says nothing about Tomcat's
        info.version = None
    if info.version:
        info.confidence = "high"
        info.add_component(info.product, info.version)

    scan_text = f"{server} {h.get('x-powered-by', '')}"
    for rx, prod in _COMPONENT_SIGS:
        m = rx.search(scan_text)
        if m:
            info.add_component(prod, m.group(1))
    m = re.search(r"Apache Tomcat/(\d[\d.]*)", f"{http.get('title') or ''} {http['body_sample']}")
    if m and info.product != "tomcat":
        info.add_component("tomcat", m.group(1))
    info.absorb_text(f"{server} {h.get('x-powered-by', '')}")
    info.extra = _server_extra(server)
    return info
