"""Command line interface (nmap-style flags)."""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import sys
from pathlib import Path

from . import __version__, report as rpt, risk
from .cvedb import CveDb
from .engine import ScanOptions, Scanner, effective_scan_type
from .models import ScanReport, severity_label
from .nvd import NvdClient
from .ports import TOP_UDP, parse_ports, top_ports
from .targets import TargetError, parse_targets, read_target_file

TIMING = {  # template -> (timeout s, retries, workers per host, hosts in parallel)
    0: (6.0, 3, 10, 1), 1: (4.0, 3, 30, 2), 2: (2.5, 2, 100, 4),
    3: (1.5, 1, 300, 16), 4: (1.0, 1, 600, 32), 5: (0.6, 0, 1000, 64),
}
SEVERITY_FLOOR = {"low": 0.1, "medium": 4.0, "high": 7.0, "critical": 9.0}
EPILOG = """\
examples:
  netscan 192.168.1.10                      open ports only (like a plain nmap scan)
  netscan -sV 192.168.1.10                  + service names and software versions
  netscan -sV --cve 192.168.1.10            + known CVEs for those versions
  netscan -sV -sC --risk 192.168.1.10       + misconfiguration checks and risk scores
  netscan -sS -p- -T4 10.0.0.5              full SYN scan (needs root), aggressive timing
  netscan -A -oJ scan.json 10.0.0.0/24      everything (-sV -O -sC --cve --risk --traceroute), save JSON
  netscan -sU -p 53,161,123 10.0.0.5        UDP scan of selected ports
  netscan -sn 192.168.1.0/24                host discovery only
  netscan --diff old.json new.json          show what changed between two scans
  netscan --lookup apache 2.4.49            CVE lookup without scanning
  netscan --manual | less                   full manual: every flag explained

Only scan systems you own or have explicit written permission to test.
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netscan", description="Terminal network scanner with service detection, "
                                "CVE matching and risk scoring.", epilog=EPILOG,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("targets", nargs="*", help="hostnames, IPs, CIDR (10.0.0.0/24), ranges (10.0.0.5-20)")
    t = p.add_argument_group("target selection")
    t.add_argument("-iL", metavar="FILE", dest="input_list", help="read targets from file")
    t.add_argument("--exclude", metavar="LIST", default="", help="comma-separated targets to skip")
    t.add_argument("--max-hosts", type=int, default=65536, help="refuse to expand beyond this many addresses")
    s = p.add_argument_group("scan techniques")
    s.add_argument("-sT", dest="tech", action="append_const", const="T", help="TCP connect scan (no privileges)")
    s.add_argument("-sS", dest="tech", action="append_const", const="S", help="TCP SYN scan (root, Linux)")
    s.add_argument("-sU", dest="tech", action="append_const", const="U", help="UDP scan")
    s.add_argument("-sV", dest="version_scan", action="store_true",
                   help="identify the service and software version on each open port")
    s.add_argument("-O", dest="os_scan", action="store_true", help="guess the operating system")
    s.add_argument("-sn", dest="ping_only", action="store_true", help="host discovery only, no port scan")
    s.add_argument("-Pn", dest="no_ping", action="store_true", help="skip host discovery, treat hosts as up")
    s.add_argument("--no-icmp", action="store_true", help="host discovery over TCP/ARP only")
    q = p.add_argument_group("ports")
    q.add_argument("-p", dest="ports", metavar="PORTS", help="e.g. 22,80,8000-8100 or - for all ports")
    q.add_argument("--top-ports", type=int, metavar="N", help="scan the N most common ports")
    q.add_argument("-F", dest="fast", action="store_true", help="fast: top 100 ports")
    d = p.add_argument_group("detection and analysis")
    d.add_argument("--cve", "--vuln", dest="cve", action="store_true",
                   help="list known CVEs for the detected software versions (implies -sV)")
    d.add_argument("-sC", "--checks", dest="checks", action="store_true",
                   help="misconfiguration checks: open Redis/Docker/..., SSH/TLS/web weaknesses, anonymous FTP (implies -sV)")
    d.add_argument("--risk", action="store_true",
                   help="score every finding and every host (turns on --cve and -sC if neither was given)")
    d.add_argument("--traceroute", action="store_true", help="show the network path (hops) to the target")
    d.add_argument("-A", dest="aggressive", action="store_true",
                   help="everything: -sV -O -sC --cve --risk --traceroute")
    d.add_argument("--light", action="store_true", help="fewer service probes (faster, less accurate; implies -sV)")
    d.add_argument("--online", action="store_true", help="--cve plus live NVD lookups (rate limited; cached)")
    d.add_argument("--nvd-key", metavar="KEY", help="NVD API key (or set NVD_API_KEY)")
    d.add_argument("--cve-db", action="append", default=[], metavar="FILE",
                   help="extra CVE JSON database (implies --cve)")
    d.add_argument("--no-rdns", action="store_true", help="skip reverse DNS")
    tm = p.add_argument_group("timing")
    tm.add_argument("-T", dest="timing", type=int, choices=range(6), default=3, metavar="0-5", help="timing template")
    tm.add_argument("--timeout", type=float, help="per-probe timeout in seconds")
    tm.add_argument("--retries", type=int, help="retransmissions per port")
    tm.add_argument("--max-rate", type=int, help="max SYN packets per second")
    o = p.add_argument_group("output")
    o.add_argument("-oN", metavar="FILE", help="write text report to FILE")
    o.add_argument("-oJ", metavar="FILE", help="write JSON report (use - for stdout)")
    o.add_argument("-oC", metavar="FILE", help="write CSV report (use - for stdout)")
    o.add_argument("-oG", metavar="FILE", help="write grepable report (use - for stdout)")
    o.add_argument("-v", dest="verbose", action="store_true", help="show finding details, fixes and references")
    o.add_argument("--reason", action="store_true", help="show why each port is in its state")
    o.add_argument("--show-all", action="store_true", help="list closed/filtered ports too")
    o.add_argument("-q", dest="quiet", action="store_true", help="no progress messages")
    o.add_argument("--no-color", action="store_true")
    o.add_argument("--fail-on", choices=list(SEVERITY_FLOOR), help="exit with status 2 if a finding reaches this severity")
    x = p.add_argument_group("other")
    x.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"), help="compare two JSON reports")
    x.add_argument("--lookup", nargs=2, metavar=("PRODUCT", "VERSION"), help="offline CVE lookup, no scan")
    x.add_argument("--manual", action="store_true", help="print the full manual (every flag explained)")
    x.add_argument("--version", action="version", version=f"netscan {__version__} by Virk7-08")
    x.add_argument("--no-banner", action="store_true", help="do not print the logo at the start of a scan")
    return p


def _norm_argv(argv: list[str]) -> list[str]:
    out = []
    for a in argv:
        out.extend(["-p", "-"] if a == "-p-" else [a])
    return out


def _err(msg: str) -> None:
    print(f"netscan: {msg}", file=sys.stderr)


def _use_color(args) -> bool:
    return not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()


def _write(path: str, text: str) -> None:
    if path == "-":
        sys.stdout.write(text)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)


def _cmd_manual() -> int:
    path = Path(__file__).parent / "data" / "HELP.md"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        _err(f"manual not found: {exc}")
        return 1
    sys.stdout.write(text)
    return 0


def _cmd_lookup(args) -> int:
    db = CveDb.load(args.cve_db)
    found = db.match(args.lookup[0], args.lookup[1])
    if not found:
        print(f"No entries for {args.lookup[0]} {args.lookup[1]} in the offline database ({len(db)} entries).")
        return 0
    for f in sorted(found, key=lambda f: -f.score):
        flags = " [exploit public]" if f.exploit_public else ""
        print(f"{f.id}  {f.score:>4.1f} {severity_label(f.score):<8} {f.title}{flags}")
        if f.detail:
            print(f"    {f.detail}")
        if f.fix:
            print(f"    fix: {f.fix}")
    return 0


def _cmd_diff(args) -> int:
    try:
        old = json.load(open(args.diff[0], encoding="utf-8"))
        new = json.load(open(args.diff[1], encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _err(f"cannot read reports: {exc}")
        return 1
    text, changed = rpt.diff_reports(old, new, _use_color(args))
    sys.stdout.write(text)
    return 0 if not changed else 3


def _public_targets(targets) -> bool:
    for t in targets:
        try:
            if ipaddress.ip_address(t.ip).is_global:
                return True
        except ValueError:
            continue
    return False


def resolve_features(args) -> tuple[dict, list[str]]:
    """Turn the analysis flags into the set of layers to run, applying implications.

    Nothing is on unless asked for. --cve/-sC need service detection; --risk and --fail-on need
    findings to work on, so they switch on --cve and -sC when neither was chosen.
    """
    notes: list[str] = []
    cve = args.cve or args.online or bool(args.cve_db) or args.aggressive
    checks = args.checks or args.aggressive
    os_scan = args.os_scan or args.aggressive
    risk = args.risk or args.aggressive
    if (risk or args.fail_on) and not (cve or checks):
        cve = checks = True
        notes.append(f"{'--risk' if risk else '--fail-on'} needs findings to work on: enabling --cve and -sC")
    service = args.version_scan or args.light or cve or checks or args.aggressive
    return {"service": service, "os": os_scan, "cve": cve, "checks": checks, "risk": risk,
            "route": args.traceroute or args.aggressive}, notes


def run(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(_norm_argv(sys.argv[1:] if argv is None else argv))
    if args.manual:
        return _cmd_manual()
    if args.lookup:
        return _cmd_lookup(args)
    if args.diff:
        return _cmd_diff(args)

    specs = list(args.targets)
    try:
        if args.input_list:
            specs += read_target_file(args.input_list)
        if not specs:
            parser.error("no targets given (try: netscan 127.0.0.1)")
        targets = parse_targets(specs, [e for e in args.exclude.split(",") if e], args.max_hosts)
    except (TargetError, OSError) as exc:
        _err(str(exc))
        return 1
    if not targets:
        _err("all targets were excluded")
        return 1

    tech = set(args.tech or [])
    if args.ping_only:
        tcp_ports, udp_ports = [], []
    else:
        try:
            if args.ports:
                ports = parse_ports(args.ports)
            elif args.fast:
                ports = top_ports(100)
            else:
                ports = top_ports(args.top_ports or 1000)
        except ValueError as exc:
            _err(f"bad port specification: {exc}")
            return 1
        udp_ports = (ports if args.ports or args.top_ports else TOP_UDP) if "U" in tech else []
        tcp_ports = ports if (tech - {"U"} or not tech) else []

    feats, feat_notes = resolve_features(args)
    if args.ping_only:
        feats = {k: False for k in feats}
        feat_notes = []
    timeout, retries, workers, hosts_par = TIMING[args.timing]
    opts = ScanOptions(
        tcp_ports=tcp_ports, udp_ports=udp_ports,
        scan_type="syn" if "S" in tech else ("connect" if "T" in tech else "auto"),
        skip_discovery=args.no_ping, icmp=not args.no_icmp,
        timeout=args.timeout or timeout, retries=args.retries if args.retries is not None else retries,
        workers=workers, host_concurrency=hosts_par,
        service_detect=feats["service"], light=args.light, checks=feats["checks"], cve=feats["cve"],
        online=args.online and feats["cve"], os_detect=feats["os"], risk=feats["risk"],
        traceroute=feats["route"], rdns=not args.no_rdns,
        show_all_states=args.show_all, nvd_key=args.nvd_key, extra_cve_db=args.cve_db,
        command="netscan " + " ".join(sys.argv[1:] if argv is None else argv),
    )
    if args.max_rate:
        opts.max_rate = args.max_rate
    if "S" in tech and effective_scan_type(opts) != "syn":
        _err("SYN scan needs Linux + root; falling back to TCP connect scan")

    try:
        db = CveDb.load(args.cve_db) if opts.cve else None
    except (OSError, ValueError, KeyError) as exc:
        _err(f"cannot load CVE database: {exc}")
        return 1
    nvd = NvdClient(args.nvd_key) if (opts.online and opts.cve) else None

    stdout_taken = "-" in (args.oJ, args.oC, args.oG)
    color = _use_color(args) and not stdout_taken
    log = (lambda m: None) if args.quiet else (lambda m: print(m, file=sys.stderr))
    if not (args.quiet or args.no_banner):
        from .banner import logo
        print(logo(sys.stderr.isatty() and not args.no_color and not os.environ.get("NO_COLOR")), file=sys.stderr)
    if _public_targets(targets):
        log("[!] public IP addresses in scope: make sure you are authorised to scan them")
    layers = [name for name, on in (("-sV", feats["service"]), ("-O", feats["os"]), ("--cve", feats["cve"]),
                                    ("-sC", feats["checks"]), ("--risk", feats["risk"]),
                                    ("--traceroute", feats["route"])) if on]
    for note in feat_notes:
        log(f"[*] {note}")
    log(f"[*] {len(targets)} target(s), {len(opts.tcp_ports)} TCP / {len(opts.udp_ports)} UDP ports, "
        f"{effective_scan_type(opts) if opts.tcp_ports else 'no'} scan, T{args.timing}"
        + (f", analysis: {' '.join(layers)}" if layers else ""))

    def on_host(h):
        if not args.quiet and len(targets) > 1:
            extra = f", risk {h.risk_score} ({h.risk_rating})" if feats["risk"] else ""
            log(f"[+] {h.ip}: {len(h.open_ports)} open{extra}")

    try:
        report: ScanReport = asyncio.run(Scanner(opts, db, nvd, log).run(targets, on_host))
    except KeyboardInterrupt:
        _err("interrupted")
        return 130
    if nvd and nvd.errors:
        log(f"[!] NVD lookups failed for {len(nvd.errors)} service(s): {nvd.errors[0]}")

    if not stdout_taken:
        sys.stdout.write(rpt.render_text(report, color, args.verbose, args.reason))
    try:
        if args.oN:
            _write(args.oN, rpt.render_text(report, False, args.verbose, args.reason))
        if args.oJ:
            _write(args.oJ, rpt.render_json(report))
        if args.oC:
            _write(args.oC, rpt.render_csv(report))
        if args.oG:
            _write(args.oG, rpt.render_grep(report))
    except OSError as exc:
        _err(f"cannot write output: {exc}")
        return 1

    if args.fail_on:
        floor = SEVERITY_FLOOR[args.fail_on]
        if any(risk.effective(f) >= floor for h in report.hosts for f in h.findings):
            return 2
    return 0


def main() -> None:
    try:
        sys.exit(run())
    except BrokenPipeError:
        sys.exit(0)
