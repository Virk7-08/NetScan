"""Result data model shared by the engine, risk scorer and reporters."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field


def severity_label(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


PRETTY = {
    "apache": "Apache httpd", "nginx": "nginx", "openresty": "OpenResty", "iis": "Microsoft IIS httpd",
    "tomcat": "Apache Tomcat", "apache-coyote": "Apache Tomcat/Coyote JSP engine", "lighttpd": "lighttpd",
    "webmin": "Webmin httpd", "jetty": "Eclipse Jetty", "gunicorn": "Gunicorn", "werkzeug": "Werkzeug httpd",
    "caddy": "Caddy httpd", "kestrel": "Microsoft Kestrel httpd", "cloudflare": "Cloudflare http proxy",
    "openssh": "OpenSSH", "dropbear": "Dropbear sshd", "vsftpd": "vsftpd", "proftpd": "ProFTPD",
    "pure-ftpd": "Pure-FTPd", "filezilla-server": "FileZilla ftpd", "microsoft-ftpd": "Microsoft ftpd",
    "exim": "Exim smtpd", "postfix": "Postfix smtpd", "sendmail": "Sendmail", "exchange": "Microsoft Exchange smtpd",
    "dovecot": "Dovecot", "mysql": "MySQL", "mariadb": "MariaDB", "vnc": "VNC (protocol)",
    "elasticsearch": "Elasticsearch REST API", "docker": "Docker Engine API", "redis": "Redis key-value store",
    "memcached": "Memcached", "mongodb": "MongoDB", "postgresql": "PostgreSQL DB",
}


@dataclass
class Finding:
    id: str                       # CVE id or check id, e.g. "CVE-2021-41773" / "redis-no-auth"
    title: str
    score: float                  # 0-10, CVSS-style
    category: str                 # cve | misconfig | crypto | exposure | web
    detail: str = ""
    port: int | None = None
    proto: str = "tcp"
    cve: str | None = None
    exploit_public: bool = False  # public exploit code is widely known
    confidence: str = "high"      # high | medium | low (low = version match only, may be backported)
    fix: str = ""
    references: list[str] = field(default_factory=list)
    source: str = "offline"       # offline | nvd | check
    adjusted: float | None = None  # score after exploit / confidence weighting (set by risk.py)

    @property
    def severity(self) -> str:
        return severity_label(self.adjusted if self.adjusted is not None else self.score)


@dataclass
class PortEntry:
    port: int
    proto: str
    state: str
    reason: str = ""
    service: str = "unknown"
    product: str | None = None
    version: str | None = None
    extra: str | None = None
    banner: str = ""
    tls: bool = False
    confidence: str = "low"
    notes: list[str] = field(default_factory=list)
    http: dict | None = None
    tls_info: dict | None = None
    auth: str | None = None       # none | required | None (unknown)
    ssh: dict | None = None
    components: list[dict] = field(default_factory=list)
    distro: bool = False
    details: dict = field(default_factory=dict)   # -sC extras: title, redirects, methods, robots, tech, tls versions...

    @property
    def label(self) -> str:
        name = PRETTY.get((self.product or "").lower(), self.product or "")
        text = " ".join(p for p in (name, self.version or "") if p)
        return f"{text} ({self.extra})" if text and self.extra else text


@dataclass
class HostResult:
    ip: str
    hostname: str | None = None
    up: bool = True
    discovery: str = ""
    rtt_ms: float | None = None
    mac: str | None = None
    os_guess: list[dict] = field(default_factory=list)
    ports: list[PortEntry] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0
    risk_rating: str = "none"
    duration_s: float = 0.0
    hidden_ports: dict[str, int] = field(default_factory=dict)  # state -> count of ports not listed
    ports_scanned: int = 0
    notes: list[str] = field(default_factory=list)   # things the user should know (skipped steps, limits)
    route: dict | None = None                        # --traceroute: {"method", "hops", "reached"}
    risk_caveats: list[str] = field(default_factory=list)   # why the risk number may be incomplete
    error: str | None = None

    @property
    def open_ports(self) -> list[PortEntry]:
        return [p for p in self.ports if p.state == "open"]


@dataclass
class ScanReport:
    tool: str
    version: str
    started: str
    finished: str = ""
    command: str = ""
    scan_type: str = ""
    hosts: list[HostResult] = field(default_factory=list)
    hosts_total: int = 0
    features: dict = field(default_factory=dict)     # which analysis layers were switched on

    def to_dict(self) -> dict:
        d = asdict(self)
        for host, hd in zip(self.hosts, d["hosts"]):
            for f, fd in zip(host.findings, hd["findings"]):
                fd["severity"] = f.severity
            if self.features and not self.features.get("risk"):
                hd["risk_score"] = hd["risk_rating"] = None       # not computed without --risk
            elif host.risk_rating == "unrated":
                hd["risk_score"] = None
        return d
