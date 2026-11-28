"""Scan orchestration: discovery -> port scan -> service detection -> CVE / checks -> risk."""
from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import time
from dataclasses import dataclass, field, replace
from typing import Callable

from . import __version__, checks, details, detect, discovery, inference, intel, osguess, risk, scanner, synscan
from .cvedb import CveDb
from .models import Finding, HostResult, PortEntry, ScanReport
from .nvd import NvdClient
from .ports import service_name
from .targets import Target

try:  # raise the fd soft limit: connect scans open many sockets at once
    import resource
except ImportError:  # Windows
    resource = None


@dataclass
class ScanOptions:
    tcp_ports: list[int] = field(default_factory=list)
    udp_ports: list[int] = field(default_factory=list)
    scan_type: str = "auto"            # auto | connect | syn
    skip_discovery: bool = False       # -Pn
    icmp: bool = True
    timeout: float = 1.5
    retries: int = 1
    workers: int = 300                 # concurrent probes per host
    max_connections: int = 1000        # concurrent connects across all hosts
    host_concurrency: int = 16
    # Analysis layers: everything is opt-in, a bare scan only finds open ports.
    service_detect: bool = False       # -sV     version detection
    light: bool = False                # fewer probes during -sV
    checks: bool = False               # -sC     misconfiguration / TLS / SSH / web checks
    cve: bool = False                  # --cve   CVE matching (needs versions, so it switches on -sV)
    online: bool = False               # --online also ask NVD
    os_detect: bool = False            # -O      OS guess
    risk: bool = False                 # --risk  scores
    traceroute: bool = False           # --traceroute  network path
    max_hops: int = 20
    rdns: bool = True
    max_rate: int = 5000               # SYN packets / second
    show_all_states: bool = False
    nvd_key: str | None = None
    extra_cve_db: list[str] = field(default_factory=list)
    command: str = ""

    def features(self) -> dict:
        return {"service": self.service_detect, "os": self.os_detect, "cve": self.cve,
                "checks": self.checks, "risk": self.risk, "route": self.traceroute}


def fd_budget(requested: int) -> int:
    if resource is None:
        return min(requested, 500)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = hard if hard != resource.RLIM_INFINITY else 65536
    if soft < target:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(target, 65536), hard))
        except (ValueError, OSError):
            pass
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    return max(20, min(requested, soft - 64))


def effective_scan_type(opts: ScanOptions) -> str:
    if opts.scan_type == "syn":
        return "syn" if synscan.available() else "connect"
    if opts.scan_type == "auto":
        return "syn" if synscan.available() else "connect"
    return "connect"


def _entry(res: scanner.PortResult, info=None) -> PortEntry:
    e = PortEntry(res.port, res.proto, res.state, res.reason, service=service_name(res.port, res.proto))
    if info is not None:
        e.service, e.product, e.version, e.extra = info.service, info.product, info.version, info.extra
        e.banner, e.tls, e.confidence, e.notes = info.banner, info.tls, info.confidence, list(info.notes)
        e.tls_info, e.auth, e.ssh, e.distro = info.tls_info, info.auth, info.ssh, info.distro
        e.components = list(info.components)
        if info.http:
            h = info.http
            e.http = {"status": h["status"], "title": h["title"], "server": h["headers"].get("server"),
                      "powered_by": h["headers"].get("x-powered-by"),
                      "location": h["headers"].get("location")}
    return e


def _version_pairs(info) -> set[tuple[str, str]]:
    """(product, version) pairs a service reveals: the service itself plus embedded components."""
    pairs = {(c["product"], c["version"]) for c in info.components if c.get("version")}
    if info.product and info.version:
        pairs.add((info.product, info.version))
    return pairs


class Scanner:
    def __init__(self, opts: ScanOptions, db: CveDb | None = None, nvd: NvdClient | None = None,
                 on_event: Callable[[str], None] | None = None):
        if (opts.cve or opts.checks or opts.light) and not opts.service_detect:
            opts = replace(opts, service_detect=True)        # these layers all need service detection
        self.opts, self.db, self.nvd = opts, db, nvd
        self.on_event = on_event or (lambda msg: None)
        self.gate = asyncio.Semaphore(fd_budget(opts.max_connections))
        self.detect_sem = asyncio.Semaphore(32)
        self.nvd_lock = asyncio.Lock()
        self.kind = effective_scan_type(opts)

    # -------------------------------------------------------------- per host
    async def scan_host(self, target: Target) -> HostResult | None:
        o, ip, t0 = self.opts, target.ip, time.monotonic()
        host = HostResult(ip=ip, hostname=target.hostname)
        ttl = window = None

        if not o.skip_discovery:
            d = await discovery.discover(ip, timeout=max(0.5, o.timeout), icmp=o.icmp)
            if not d.up:
                return None
            host.discovery, host.rtt_ms, host.mac, ttl = d.method, d.rtt_ms, d.mac, d.ttl
        else:
            host.discovery = "skipped (-Pn)"

        rdns = asyncio.create_task(discovery.reverse_dns(ip)) if o.rdns and not host.hostname else None
        route_task = None
        if o.traceroute:
            route_task = asyncio.create_task(intel.trace(ip, o.max_hops, 1.0, discovery.reverse_dns))

        results: list[scanner.PortResult] = []
        if o.tcp_ports:
            if self.kind == "syn" and ":" not in ip:        # raw SYN scan is IPv4 only
                results += await asyncio.to_thread(
                    synscan.syn_scan, ip, o.tcp_ports, o.timeout, o.retries, o.max_rate)
                seen = next((r for r in results if r.ttl), None)
                if seen:
                    ttl, window = seen.ttl, seen.window
            else:
                results += await scanner.connect_scan(ip, o.tcp_ports, o.timeout, o.workers, o.retries, self.gate)
        if o.udp_ports:
            results += await asyncio.to_thread(scanner.udp_scan, ip, o.udp_ports, max(o.timeout, 1.0), o.retries)

        host.ports_scanned = len(results)
        if o.show_all_states:
            shown = results
        else:
            shown = [r for r in results if r.state == "open"]
            for r in results:
                if r.state != "open":
                    host.hidden_ports[r.state] = host.hidden_ports.get(r.state, 0) + 1

        infos: dict[tuple[int, str], object] = {}
        findings: list[Finding] = []
        open_tcp = [r for r in shown if r.proto == "tcp" and r.state == "open"]
        if o.service_detect and open_tcp:
            async def one(r):
                async with self.detect_sem:
                    info = await detect.detect_service(ip, r.port, max(o.timeout, 2.0), host.hostname, o.light)
                    if info is not None and not o.light:
                        await inference.enrich_http(ip, r.port, info, max(o.timeout, 2.0), host.hostname)
                        inference.enrich_ssh(info)
                    return r, info
            for r, info in await asyncio.gather(*(one(r) for r in open_tcp)):
                infos[(r.port, "tcp")] = info
        if o.service_detect:
            for r in shown:
                if r.proto == "udp" and r.state == "open":
                    info, found = checks.udp_analyse(r.port, r.data)
                    infos[(r.port, "udp")] = info
                    if o.checks:
                        findings += found

        host.ports = [_entry(r, infos.get((r.port, r.proto))) for r in shown]

        os_hints: list[str] = []
        for info in infos.values():
            for h in getattr(info, "os_hints", []):
                if h not in os_hints:
                    os_hints.append(h)
        if o.os_detect:
            if ttl is None:                       # no raw socket: ask the system ping tool for the reply TTL
                ttl = await asyncio.to_thread(intel.ping_ttl, ip)
            host.os_guess = osguess.guess_os(ttl, window, host.ports, os_hints)
            if not host.os_guess:
                host.notes.append("OS detection: not enough evidence (the reply TTL needs root plus host discovery "
                                  "or -sS; -sV adds banner hints)")

        no_version: list[str] = []
        for entry in host.ports:
            info = infos.get((entry.port, entry.proto))
            if info is None or entry.state != "open":
                continue
            if o.checks and entry.proto == "tcp":
                findings += checks.passive_checks(entry.port, info)
                findings += await checks.active_checks(ip, entry.port, info, max(o.timeout, 2.0), host.hostname)
                det, det_findings = await details.collect(ip, entry.port, info, max(o.timeout, 2.0), host.hostname)
                entry.details = det
                findings += det_findings
            if o.cve and self.db:
                if _version_pairs(info):
                    findings += await self._cve(entry, info, tuple(os_hints))
                else:
                    no_version.append(f"{entry.port}/{entry.proto}")
        if no_version:
            listed = ", ".join(no_version[:8]) + (f" (+{len(no_version) - 8} more)" if len(no_version) > 8 else "")
            host.notes.append(f"CVE matching skipped on {listed}: no software version detected "
                              "(the server hides it, or the service was not recognised)")

        host.findings = findings
        risk.finalize(host, o.risk)
        if o.risk:
            self._risk_caveats(host, no_version)
        if route_task:
            host.route = await route_task
            if not host.route["hops"]:
                host.notes.append(f"Traceroute failed: {host.route['method']}")
        if rdns:
            host.hostname = await rdns
        host.duration_s = round(time.monotonic() - t0, 2)
        return host

    def _risk_caveats(self, host: HostResult, no_version: list[str]) -> None:
        o = self.opts
        if not o.cve:
            host.risk_caveats.append("CVE matching was not run (add --cve)")
        if not o.checks:
            host.risk_caveats.append("configuration checks were not run (add -sC)")
        if no_version:
            host.risk_caveats.append(f"{len(no_version)} service(s) hide their version, so CVEs could not be matched")
        if not host.findings and host.open_ports and (not o.cve or len(no_version) >= len(
                [p for p in host.open_ports if p.proto == "tcp"])):
            host.risk_score, host.risk_rating = 0, "unrated"

    async def _cve(self, entry: PortEntry, info, os_names: tuple[str, ...]) -> list[Finding]:
        out: list[Finding] = []
        for product, version in sorted(_version_pairs(info)):
            matched = self.db.match(product, version, distro=info.distro, os_names=os_names,
                                    port=entry.port, proto=entry.proto)
            out += matched
            if self.nvd:
                async with self.nvd_lock:
                    out += await asyncio.to_thread(
                        self.nvd.findings, product, version, known={f.id for f in matched},
                        distro=info.distro, port=entry.port, proto=entry.proto)
        return out

    # -------------------------------------------------------------- whole scan
    async def run(self, targets: list[Target], on_host: Callable[[HostResult], None] | None = None) -> ScanReport:
        kinds = ([self.kind] if self.opts.tcp_ports else []) + (["udp"] if self.opts.udp_ports else [])
        report = ScanReport("netscan", __version__, dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                            command=self.opts.command, scan_type="+".join(kinds) or "ping", hosts_total=len(targets),
                            features=self.opts.features())
        sem = asyncio.Semaphore(self.opts.host_concurrency)

        async def guarded(t: Target):
            async with sem:
                try:
                    host = await self.scan_host(t)
                except Exception as exc:  # one bad host must not kill the scan
                    host = HostResult(ip=t.ip, hostname=t.hostname, error=f"{type(exc).__name__}: {exc}")
                if host and on_host:
                    on_host(host)
                return host

        hosts = [h for h in await asyncio.gather(*(guarded(t) for t in targets)) if h]
        report.hosts = sorted(hosts, key=lambda h: ipaddress.ip_address(h.ip))
        report.finished = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        return report
