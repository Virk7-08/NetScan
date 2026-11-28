"""Output formats: terminal text, JSON, CSV, grepable, and scan-to-scan diff.

What appears depends on which analysis flags were used (report.features): a bare scan shows
ports only; -sV adds versions, -O the OS guess, --cve / -sC findings, --risk the scores.
"""
from __future__ import annotations

import csv
import io
import json
import shutil
import textwrap

from .models import HostResult, ScanReport, severity_label
from .risk import effective

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
ALL_FEATURES = {"service": True, "os": True, "cve": True, "checks": True, "risk": True, "route": True}
_COLORS = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2",
           "minimal": "32", "none": "32", "unrated": "33", "open": "32", "bold": "1", "dim": "2", "green": "32"}


# Soft highlighter backgrounds (256-colour, dark tints with bright text) so key facts stand out without shouting.
_HL = {"critical": "48;5;88", "high": "48;5;130", "medium": "48;5;94", "low": "48;5;24", "info": "48;5;54",
       "good": "48;5;22", "warn": "48;5;130", "unrated": "48;5;94", "minimal": "48;5;22", "none": "48;5;22"}


class Style:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: str, kind: str) -> str:
        code = _COLORS.get(kind)
        return f"\033[{code}m{text}\033[0m" if self.enabled and code else text

    def hl(self, text: str, kind: str) -> str:
        """Highlight important information with a soft background, like a search match."""
        code = _HL.get(kind)
        return f"\033[{code};38;5;255m {text} \033[0m" if self.enabled and code else text


def _feats(report: ScanReport) -> dict:
    return {**ALL_FEATURES, **report.features} if report.features else dict(ALL_FEATURES)


def _has_findings(feats: dict) -> bool:
    return bool(feats["cve"] or feats["checks"])


def _clip(text: str, width: int) -> str:
    return text if len(text) <= width else text[: max(0, width - 1)] + "…"


def _host_header(h: HostResult, st: Style, feats: dict) -> list[str]:
    name = f" ({h.hostname})" if h.hostname else ""
    lines = [st(f"Host {h.ip}{name}", "bold")]
    bits = []
    if h.discovery:
        rtt = f", {h.rtt_ms:.1f} ms" if h.rtt_ms is not None else ""
        bits.append(f"up via {h.discovery}{rtt}")
    if h.mac:
        bits.append(f"MAC {h.mac}")
    if bits:
        lines.append("  " + "; ".join(bits))
    if feats["os"] and h.os_guess:
        lines.append("  OS guess: " + ", ".join(
            st.hl(f"{o['name']} ({o['confidence']}%)", "info") if i == 0 else f"{o['name']} ({o['confidence']}%)"
            for i, o in enumerate(h.os_guess)))
    if feats["risk"]:
        if h.risk_rating == "unrated":
            lines.append("  Risk: " + st.hl("NOT RATED", "unrated") + " (nothing could be assessed; see notes)")
        else:
            part = f" (partial: {'; '.join(h.risk_caveats)})" if h.risk_caveats else ""
            lines.append("  Risk: " + st.hl(f"{h.risk_score}/100 {h.risk_rating.upper()}", h.risk_rating) + part)
    return lines


def _cert_lines(p, st: Style) -> list[str]:
    c = (p.tls_info or {}).get("cert")
    if not c:
        return []
    cn = lambda n: n if isinstance(n, str) else ", ".join(f"{k}={v}" for k, v in (n or {}).items())
    flags = []
    if c.get("self_signed"):
        flags.append(st.hl("self-signed", "warn"))
    if c.get("expired"):
        flags.append(st.hl("EXPIRED", "critical"))
    elif c.get("days_left") is not None:
        flags.append(f"{c['days_left']} days left")
    out = [f"Certificate: {cn(c.get('subject'))}  [{', '.join(flags)}]",
           f"Issuer: {cn(c.get('issuer'))}",
           f"Valid: {c.get('not_before', '')[:10]} to {c.get('not_after', '')[:10]}",
           f"Key: {c.get('key_type')} {c.get('key_bits') or ''}, signature {c.get('sig_alg')}".replace("  ", " ")]
    if c.get("sans"):
        out.append("Names: " + ", ".join(c["sans"][:6]) + (" ..." if len(c["sans"]) > 6 else ""))
    return out


def _detail_lines(h: HostResult, st: Style, width: int) -> list[str]:
    hi = lambda t: st.hl(t, "info")  # noqa: E731
    out: list[str] = []
    for p in h.ports:
        d, items = p.details or {}, []
        if "title" in d or "status" in d:
            items.append(f"Page title: {hi(d['title']) if d.get('title') else '(none)'}  (HTTP {d.get('status')})")
        items += [f"Redirect: {r}" for r in d.get("redirects", [])]
        if d.get("methods"):
            items.append("Methods: " + ", ".join(d["methods"]))
        if d.get("robots"):
            items.append("robots.txt: " + ", ".join(d["robots"]))
        if d.get("tech"):
            items.append("Technologies: " + ", ".join(hi(t) for t in d["tech"]))
        if p.tls:
            items += _cert_lines(p, st)
        if d.get("tls_versions"):
            items.append("TLS versions: " + ", ".join(d["tls_versions"]))
        if d.get("alpn"):
            items.append("HTTP/2: " + ("yes" if d["alpn"] == "h2" else f"no (ALPN {d['alpn']})"))
        if d.get("smtp_capabilities"):
            items.append("SMTP: " + ", ".join(d["smtp_capabilities"][:10]))
        if items:
            out.append(st(f"  {p.port}/{p.proto} details", "bold"))
            for it in items:
                out.extend(textwrap.wrap(it, width=width - 6, initial_indent="    | ", subsequent_indent="    |   "))
    return out


def _route_lines(h: HostResult, st: Style) -> list[str]:
    from .intel import compress_hops
    r = h.route
    if not r or not r.get("hops"):
        return []
    state = "reached" if r.get("reached") else "target did not answer the trace (filtered)"
    out = [st(f"  Route to target ({r.get('method')}, {state})", "bold")]
    for hop in compress_hops(r["hops"]):
        if hop.get("silent"):
            span = hop["first"] if hop["first"] == hop["last"] else f"{hop['first']}-{hop['last']}"
            out.append(f"    {span:>5}  * (no reply)")
        else:
            name = f"  {hop['host']}" if hop.get("host") else ""
            rtt = f"{hop['rtt_ms']:.1f} ms" if hop.get("rtt_ms") is not None else ""
            out.append(f"    {hop['hop']:>5}  {hop['ip']:<16}{rtt:>10}{name}")
    return out


def _port_table(h: HostResult, st: Style, width: int, reason: bool, feats: dict) -> list[str]:
    if not h.ports:
        return ["  No open ports found."]
    show_ver = feats["service"]
    rows = []
    for p in h.ports:
        svc = p.service + ("+tls" if p.tls and p.service != "https" else "")
        ver = (p.label or (p.banner[:60] if p.confidence == "low" and p.banner else "")) if show_ver else ""
        rows.append((f"{p.port}/{p.proto}", p.state, svc, ver, p.reason if reason else ""))
    w0 = max(4, *(len(r[0]) for r in rows))
    w1 = max(5, *(len(r[1]) for r in rows))
    w2 = max(7, *(len(r[2]) for r in rows))
    wr = max(6, *(len(r[4]) for r in rows)) if reason else 0
    head = f"  {'PORT':<{w0}}  {'STATE':<{w1}}  {'SERVICE':<{w2}}"
    if reason:
        head += f"  {'REASON':<{wr}}"
    if show_ver:
        head += "  VERSION"
    out = [st(head, "dim")]
    vw = max(20, width - len(head) - 2)
    for port, state, svc, ver, why in rows:
        line = f"  {port:<{w0}}  {st(f'{state:<{w1}}', 'open' if state == 'open' else 'dim')}  {svc:<{w2}}"
        if reason:
            line += f"  {why:<{wr}}"
        if show_ver:
            line += "  " + (st.hl(_clip(ver, vw), "info") if ver else "")
        out.append(line.rstrip())
    return out


def _finding_lines(h: HostResult, st: Style, width: int, verbose: bool, feats: dict) -> list[str]:
    if not h.findings:
        return ["  No findings."]
    out = [st(f"  Findings ({len(h.findings)})", "bold")]
    for f in h.findings:
        sev = f.severity
        where = f"{f.port}/{f.proto}" if f.port else "-"
        plain = f"{sev.upper()} {effective(f):.1f}"
        if sev in ("critical", "high", "medium"):
            tag = st.hl(plain, sev) + " " * (15 - len(plain) - 2)       # hl adds one space on each side
        else:
            tag = st(plain, sev) + " " * (15 - len(plain))
        flags = ""
        if f.exploit_public:
            flags += " " + st.hl("exploit public", "critical")
        if f.confidence == "low":
            flags += st(" [low confidence]", "dim")
        head = f"    {tag}  {f.id:<18} {where:<10} "
        room = max(30, width - 4 - 8 - 5 - 2 - 18 - 1 - 10 - 1)
        out.append(head + (f.title if verbose else _clip(f.title, room)) + flags)
        if verbose:
            pad = " " * 8
            for label, text in (("detail", f.detail), ("fix", f.fix)):
                if text:
                    out.extend(textwrap.wrap(f"{label}: {text}", width=width - 8, initial_indent=pad,
                                             subsequent_indent=pad + "    "))
            for ref in f.references[:2]:
                out.append(f"{pad}ref: {ref}")
    return out


def render_host(h: HostResult, color: bool = False, verbose: bool = False, reason: bool = False,
                features: dict | None = None) -> str:
    st = Style(color)
    feats = {**ALL_FEATURES, **(features or {})}
    width = max(80, shutil.get_terminal_size((100, 24)).columns)
    if h.error:
        return "\n".join(_host_header(h, st, ALL_FEATURES | {"risk": False, "os": False})[:1]
                         + [f"  error: {h.error}"]) + "\n"
    if h.ports_scanned == 0:
        header = _host_header(h, st, feats | {"risk": False, "os": False})
        return "\n".join(header + ["  (host discovery only: no ports scanned)"]) + "\n"
    lines = _host_header(h, st, feats) + [""]
    lines += _port_table(h, st, width, reason, feats)
    if h.hidden_ports:
        hid = ", ".join(f"{n} {s}" for s, n in sorted(h.hidden_ports.items()))
        lines.append(st(f"  ({hid} ports not shown)", "dim"))
    if feats["checks"]:
        det = _detail_lines(h, st, width)
        if det:
            lines += [""] + det
    if feats["route"]:
        rt = _route_lines(h, st)
        if rt:
            lines += [""] + rt
    if _has_findings(feats):
        lines += [""] + _finding_lines(h, st, width, verbose, feats)
    for note in h.notes:
        lines.append(st(f"  note: {note}", "dim"))
    return "\n".join(lines) + "\n"


def render_text(report: ScanReport, color: bool = False, verbose: bool = False, reason: bool = False) -> str:
    st = Style(color)
    feats = _feats(report)
    out = [st(f"netscan {report.version} by Virk7-08", "bold") + f"  started {report.started}  ({report.scan_type} scan)", ""]
    for h in report.hosts:
        out.append(render_host(h, color, verbose, reason, feats))
    out.append(render_summary(report, color))
    return "\n".join(out)


def render_summary(report: ScanReport, color: bool = False) -> str:
    st = Style(color)
    feats = _feats(report)
    open_ports = sum(len(h.open_ports) for h in report.hosts)
    lines = [f"Scanned {report.hosts_total} address(es): {len(report.hosts)} up, {open_ports} open port(s)"]
    if _has_findings(feats):
        counts = {s: 0 for s in SEV_ORDER}
        for h in report.hosts:
            for f in h.findings:
                counts[f.severity] += 1
        lines.append("Findings: " + ", ".join(st(f"{counts[s]} {s}", s) for s in SEV_ORDER[:4]))
    if feats["risk"]:
        rated = [h for h in report.hosts if h.risk_rating != "unrated"]
        worst = max(rated, key=lambda h: h.risk_score, default=None)
        if worst:
            lines.append(f"Highest risk: {worst.ip} {worst.risk_score}/100 ({worst.risk_rating})")
        unrated = len(report.hosts) - len(rated)
        if unrated:
            lines.append(f"Not rated: {unrated} host(s) (no versions / checks to assess)")
    lines.append(f"Finished {report.finished}")
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------------- machine formats

def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, default=str)


def render_csv(report: ScanReport) -> str:
    feats = _feats(report)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["host", "hostname", "host_risk", "port", "proto", "state", "service", "product", "version",
                "finding_id", "severity", "score", "confidence", "exploit_public", "title"])
    for h in report.hosts:
        risk = h.risk_score if feats["risk"] else ""
        by_port: dict[tuple, list] = {}
        for f in h.findings:
            by_port.setdefault((f.port, f.proto), []).append(f)
        seen = set()
        for p in h.ports:
            seen.add((p.port, p.proto))
            base = [h.ip, h.hostname or "", risk, p.port, p.proto, p.state, p.service,
                    p.product or "", p.version or ""]
            fs = by_port.get((p.port, p.proto), [])
            if not fs:
                w.writerow(base + [""] * 6)
            for f in fs:
                w.writerow(base + [f.id, f.severity, effective(f), f.confidence, f.exploit_public, f.title])
        for key, fs in by_port.items():
            if key not in seen:
                for f in fs:
                    w.writerow([h.ip, h.hostname or "", risk, key[0] or "", key[1], "", "", "", "",
                                f.id, f.severity, effective(f), f.confidence, f.exploit_public, f.title])
    return buf.getvalue()


def render_grep(report: ScanReport) -> str:
    feats = _feats(report)
    lines = [f"# netscan {report.version} scan initiated {report.started} as: {report.command}"]
    for h in report.hosts:
        name = f"({h.hostname})" if h.hostname else "()"
        lines.append(f"Host: {h.ip} {name}\tStatus: Up")
        ports = ", ".join(f"{p.port}/{p.state}/{p.proto}//{p.service}//{p.label}/" for p in h.ports)
        line = f"Host: {h.ip} {name}\tPorts: {ports}"
        if feats["os"] and h.os_guess:
            line += f"\tOS: {h.os_guess[0]['name']}"
        if feats["risk"]:
            line += f"\tRisk: {h.risk_score} {h.risk_rating}" if h.risk_rating != "unrated" else "\tRisk: unrated"
        if _has_findings(feats):
            line += f"\tFindings: {len(h.findings)}"
        lines.append(line)
    lines.append(f"# netscan done at {report.finished} -- {len(report.hosts)} host(s) up")
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------------- diff

def _layers(doc: dict) -> dict:
    """Analysis layers a stored report was made with (reports from older versions had everything)."""
    return {**ALL_FEATURES, **doc.get("features", {})}


def _index(doc: dict) -> dict[str, dict]:
    out = {}
    for h in doc.get("hosts", []):
        out[h["ip"]] = {
            "risk": h.get("risk_score"),
            "ports": {(p["port"], p["proto"]): p for p in h.get("ports", []) if p.get("state") == "open"},
            "findings": {(f["id"], f.get("port"), f.get("proto")): f for f in h.get("findings", [])},
        }
    return out


def diff_reports(old: dict, new: dict, color: bool = False) -> tuple[str, bool]:
    """Return (text, changed). Compares open ports always; versions, findings and risk only when
    both reports were made with the flags that produce them."""
    st = Style(color)
    lo, ln = _layers(old), _layers(new)
    cmp_versions = lo["service"] and ln["service"]
    cmp_findings = _has_findings(lo) and _has_findings(ln)
    cmp_risk = lo["risk"] and ln["risk"]
    a, b = _index(old), _index(new)
    lines: list[str] = []

    def add(sym: str, kind: str, text: str) -> None:
        lines.append("  " + st(sym, kind) + " " + text)

    def ip_key(s: str):
        return tuple(int(x) for x in s.split(".")) if s.count(".") == 3 else (0,)

    for ip in sorted(set(a) | set(b), key=ip_key):
        if ip not in a:
            lines.append(st(f"Host {ip}", "bold") + st("  NEW HOST", "high"))
            ha, hb = {"risk": 0, "ports": {}, "findings": {}}, b[ip]
        elif ip not in b:
            lines.append(st(f"Host {ip}", "bold") + st("  no longer responding", "medium"))
            continue
        else:
            ha, hb = a[ip], b[ip]
        start = len(lines)
        for key in sorted(set(ha["ports"]) | set(hb["ports"])):
            pa, pb = ha["ports"].get(key), hb["ports"].get(key)
            tag = f"{key[0]}/{key[1]}"
            if pa is None:
                what = f"{pb.get('service')} {pb.get('product') or ''} {pb.get('version') or ''}" if cmp_versions \
                    else f"{pb.get('service')}"
                add("+", "high", f"port {tag} opened: {what}".rstrip())
            elif pb is None:
                add("-", "low", f"port {tag} closed (was {pa.get('service')})")
            elif cmp_versions and (pa.get("product"), pa.get("version")) != (pb.get("product"), pb.get("version")):
                add("~", "medium", f"port {tag} version changed: {pa.get('product') or '?'} {pa.get('version') or '?'}"
                                    f" -> {pb.get('product') or '?'} {pb.get('version') or '?'}")
        if cmp_findings:
            for key in sorted(set(ha["findings"]) | set(hb["findings"]), key=lambda k: (str(k[1]), k[0])):
                fa, fb = ha["findings"].get(key), hb["findings"].get(key)
                where = f"{key[1]}/{key[2]}" if key[1] else "-"
                if fa is None:
                    sev = fb.get("severity") or severity_label(fb.get("score", 0))
                    add("+", sev, f"new finding [{sev.upper()}] {key[0]} on {where}: {fb['title'][:80]}")
                elif fb is None:
                    add("-", "low", f"resolved {key[0]} on {where}")
        if cmp_risk and ha["risk"] is not None and hb["risk"] is not None and hb["risk"] != ha["risk"]:
            delta = hb["risk"] - ha["risk"]
            add("~", "high" if delta > 0 else "low", f"risk {ha['risk']} -> {hb['risk']} ({delta:+d})")
        if len(lines) > start and ip in a:
            lines.insert(start, st(f"Host {ip}", "bold"))
    skipped = []
    if not cmp_versions:
        skipped.append("versions (-sV)")
    if not cmp_findings:
        skipped.append("findings (--cve / -sC)")
    if not cmp_risk:
        skipped.append("risk (--risk)")
    footer = ("(not compared, because one of the reports was made without the flag: " + ", ".join(skipped) + ")\n") \
        if skipped else ""
    if not lines:
        return "No differences.\n" + footer, False
    return "\n".join(lines) + "\n" + footer, True
