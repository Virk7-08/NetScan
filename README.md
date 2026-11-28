# NetScan

```
  _   _      _   ____
 | \ | | ___| |_/ ___|  ___ __ _ _ __
 |  \| |/ _ \ __\___ \ / __/ _` | '_ \
 | |\  |  __/ |_ ___) | (_| (_| | | | |
 |_| \_|\___|\__|____/ \___\__,_|_| |_|
  network scanner  |  ports . CVE . risk . recon      by Virk7-08
```

A terminal-only network scanner in pure Python (standard library, no dependencies).
It does the usual nmap-style work, and adds **CVE detection**, **risk scoring**, **misconfiguration
checks** and **scan diffing** on top.

> Only scan systems you own or have explicit written permission to test.

## Quick start

```bash
# 1. install the `netscan` command (once)
sudo ./install.sh                         # -> /usr/local/bin/netscan, also works as `sudo netscan ...`
PREFIX="$HOME/.local" ./install.sh        # no root: -> ~/.local/bin/netscan (make sure it is on PATH)

# 2. use it like nmap
netscan -sV 192.168.1.10
sudo netscan -sS -p- -T4 10.0.0.5         # SYN scan (Linux + root)

# no install needed either:
python3 scan.py -sV 192.168.1.10
```

Remove it with `sudo ./uninstall.sh` (same `PREFIX` as the install). `pip install .` also works and
creates the same `netscan` command.

Written for Python 3.9+, but **only tested on 3.13**. A SYN scan, ICMP echo with TTL and
MAC lookup need Linux + root; everything else works unprivileged. Only tested on Linux.

## What it does

Everything beyond finding open ports is **opt-in, one flag per feature** (full manual: `netscan --manual`, or `HELP.md`):

| You type | You get |
|---|---|
| `netscan IP` | open ports only (PORT / STATE / SERVICE), like a plain nmap scan |
| `netscan -sV IP` | + software versions |
| `netscan -O IP` | + OS guess |
| `netscan --cve IP` | + known CVEs for the detected versions (turns on `-sV`) |
| `netscan -sC IP` | + misconfiguration / weakness checks (turns on `-sV`) |
| `netscan --risk IP` | + severity scores and a 0-100 risk per host (turns on `--cve` and `-sC` if neither was given) |
| `netscan -A IP` | everything: `-sV -O -sC --cve --risk --traceroute` |

What each part can do:

| Area | Details |
|---|---|
| Targets | hostnames, IPs, CIDR, `10.0.0.5-20`, `10.0.0.1-10.0.0.9`, `-iL file`, `--exclude` |
| Discovery | ICMP echo + TCP ping + ARP cache, `-Pn` to skip, `-sn` for discovery only |
| Scan types | `-sT` TCP connect (asyncio), `-sS` raw-socket SYN, `-sU` UDP with protocol-specific probes |
| Ports | `-p 22,80,8000-8100`, `-p-`, `--top-ports N`, `-F` |
| `-sV` Service detection | banners (SSH, FTP, SMTP, POP3, IMAP, MySQL/MariaDB, VNC, Telnet), HTTP/HTTPS fingerprinting, Redis, memcached, MongoDB, Elasticsearch, Docker API, TLS on any port |
| `-O` OS guess | TTL / TCP window / banner hints, with a confidence percentage |
| **`--cve`** CVE detection | 45 curated entries offline (version-range matching), optional live NVD lookup with `--online` |
| **`--risk`** Risk scoring | per finding (0-10) and per host (0-100), see below |
| **`-sC`** Checks | exposed Redis/Docker/Elasticsearch/VNC/memcached/MongoDB, SNMP `public`, anonymous FTP, SSH weak algorithms + Terrapin, TLS certificate problems, legacy TLS, HTTP header/cookie hygiene, exposed `.git`, `.env`, `phpinfo`, Werkzeug console |
| Output | coloured text, `-oN` text, `-oJ` JSON, `-oC` CSV, `-oG` grepable (nmap-style) |
| **Diff** | `--diff old.json new.json` shows opened/closed ports, version changes, new/resolved findings |
| CI use | `--fail-on high` exits with status 2 when a finding reaches that severity |

## Examples

```bash
netscan 192.168.1.10                         # open ports only
netscan -sV 192.168.1.10                     # + services and versions
netscan -sV --cve 192.168.1.10               # + known CVEs
netscan -sV -sC --risk 192.168.1.10          # + checks and scores
netscan -A -v -oJ scan.json 10.0.0.0/24      # everything, show details, save JSON
netscan -sU -p 53,123,161 10.0.0.5           # UDP (DNS, NTP, SNMP)
netscan -sn 192.168.1.0/24                   # who is up?
netscan --diff last_week.json scan.json      # what changed?
netscan --lookup apache 2.4.49               # CVE lookup without scanning
netscan --online --nvd-key KEY 10.0.0.5      # CVEs from NVD as well (cached, rate limited)
netscan --fail-on high -q 10.0.0.5           # CI gate (turns on --cve and -sC)
```

Exit codes: `0` ok, `1` error, `2` `--fail-on` threshold reached, `3` `--diff` found differences, `130` interrupted.

`-sC` / `--checks` (and `-A`) send a few extra requests on top of version detection: an anonymous FTP
login attempt, legacy TLS handshakes, a handful of well-known web paths. They are non-destructive: no
exploitation, no brute forcing, no payloads.

If a server hides its version (e.g. `Server: Apache` with no number), `--cve` has nothing to match and
prints a note saying so instead of a misleading "no findings".

## How `--risk` works

Without `--risk`, findings show their plain base score. With it, per finding: `adjusted = min(10, score + 1 if public exploit known) x confidence`, where confidence is
1.0 (high), 0.85 (medium, needs a specific module/config) or 0.5 (low).

**Backports matter.** When a banner shows a vendor-packaged build (Ubuntu, Debian, RHEL, ...) a version
match is flagged *low confidence*: distributions patch CVEs without bumping the upstream version, so
`OpenSSH_8.9p1 Ubuntu` or `Apache/2.4.52 (Ubuntu)` may well be fixed. Check the package changelog.

Per host: noisy-OR over findings, `100 x (1 - prod(1 - 0.9 x (adjusted/10)^2))`. One critical issue
dominates, many small ones add up, and it never exceeds 100.
Ratings: >=80 critical, >=60 high, >=35 medium, >=10 low, otherwise minimal.

## Limitations (read these)

* **The offline CVE database is a small curated seed (45 entries), not a replacement for a vulnerability
  scanner.** CVSS scores were entered by hand from public advisories: verify them against NVD before
  putting them in a report. Use `--online` for broad coverage, or extend the DB with `--cve-db my.json`
  (same format as `netscan/data/cves.json`: `id`, `products`, `ranges` like `">=2.4.49,<=2.4.50"`, `score`, ...).
* CVE matching is **version-based**. It does not send exploits, so "vulnerable" means "version in range",
  never "confirmed exploitable". Entries with a `requires` field depend on a module or configuration.
* `--traceroute` was tested with parser tests and loopback only; the Windows `tracert`/`ping` paths were never run on Windows.
* `--online` has **not been exercised against the live NVD API** during development (no network in the
  build sandbox); the request/response handling is unit-tested against a sample response only.
* SYN scanning is Linux + root only (BSD/macOS do not deliver inbound TCP to raw sockets). Elsewhere
  the scanner falls back to connect scans automatically. IPv6 targets use connect/UDP scans only, and IPv6 is **untested** (the build sandbox had no IPv6).
* UDP results are inherently fuzzy: Linux rate-limits ICMP unreachables, so closed ports can show
  as `open|filtered`. The default UDP list is short on purpose.
* OS detection is a heuristic, not nmap's packet-level fingerprinting.
* Developed and tested against localhost fake services (`tests/fake_services.py`), not against a wide
  range of real devices. Expect to tune fingerprints for gear you care about.

## Tests

```bash
python3 -m unittest discover -s tests -t .       # 55 tests, ~20 s
python3 tests/fake_services.py                   # leave deliberately vulnerable-looking fakes running
python3 scan.py -A -v -p 20000-20999 127.0.0.1   # ...and scan them
```

## Layout

```
netscan/targets.py      target parsing          netscan/detect.py       service detection driver
netscan/ports.py        port lists, names       netscan/fingerprint.py  banner / HTTP parsing
netscan/scanner.py      connect + UDP scans     netscan/sshkex.py       SSH KEXINIT + weak-crypto analysis
netscan/synscan.py      raw SYN scan            netscan/tlsinfo.py      X.509 DER parser
netscan/discovery.py    ICMP / TCP / ARP        netscan/checks.py       misconfiguration checks
netscan/cvedb.py        offline CVE matching    netscan/risk.py         scoring
netscan/nvd.py          NVD online lookup       netscan/report.py       text/JSON/CSV/grep/diff
netscan/engine.py       orchestration           netscan/cli.py          command line
```
## NetScan in Action

### Network Scanning
![Network Scan](demo/Screenshot%20From%202026-11-28%2013-15-41.png)

### Service Detection & Analysis
![Service Detection](demo/Screenshot%20From%202026-11-28%2013-16-36.png)

### Risk Assessment & Findings
![Risk Assessment](demo/Screenshot%20From%202026-11-28%2013-17-05.png)
