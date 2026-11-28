# NetScan manual

```
netscan [options] <target> [<target> ...]
netscan --diff OLD.json NEW.json
netscan --lookup <product> <version>
```

`netscan` finds hosts and open ports, and can go further: identify services and versions, guess the
operating system, match versions against known CVEs, check for misconfigurations and score the risk.
Flags follow nmap's naming where an equivalent exists, so `netscan -sV 192.168.1.10` does what you
would expect.

Only scan systems you own or have written permission to test.

Print this manual any time with `netscan --manual` (pipe to `less` for paging). A shorter
summary is in `netscan --help`.

---

## 0. The main idea: nothing is analysed unless you ask

A bare `netscan <ip>` only finds open ports, like a plain nmap scan. Every extra feature is
switched on by its own flag:

| You type | You get |
|---|---|
| `netscan IP` | Open ports: PORT, STATE, SERVICE (the service name is a guess from the port number, e.g. 80 = http) |
| `netscan -sV IP` | + the real service and software **version** (VERSION column) |
| `netscan -O IP` | + an **operating system** guess |
| `netscan --cve IP` | + known **CVEs** for the detected versions (turns on `-sV`, because CVEs need versions) |
| `netscan -sC IP` | + **misconfiguration and weakness checks** (turns on `-sV`) |
| `netscan --risk IP` | + **scores**: adjusted severity per finding and a 0-100 risk per host (turns on `--cve` and `-sC` if you chose neither, otherwise there would be nothing to score) |
| `netscan --traceroute IP` | + the **network path** (every router between you and the target) |
| `netscan -A IP` | **Everything, down to the root of the target**: `-sV -O -sC --cve --risk --traceroute` |

Flags combine freely: `netscan -sV --cve IP` gives versions and CVEs, but no checks and no scores.

---

## 1. Targets

A target is a hostname, an IP address, a CIDR block, or a range. Give as many as you like.

| Form | Example | Meaning |
|---|---|---|
| IP | `192.168.1.10` | one host |
| Hostname | `scanme.example.com` | resolved to an IPv4 address (IPv6 if there is no IPv4) |
| CIDR | `192.168.1.0/24` | every host in the block (network and broadcast addresses skipped) |
| Short range | `192.168.1.5-20` | last octet from 5 to 20 |
| Full range | `10.0.0.1-10.0.2.50` | from the first address to the second |

| Flag | What it does |
|---|---|
| `-iL FILE` | Read targets from a file. Separate them with spaces, commas or new lines. Text after `#` is a comment. |
| `--exclude LIST` | Skip these targets. Comma-separated; accepts the same forms as targets (`--exclude 10.0.0.1,10.0.0.200-210`). |
| `--max-hosts N` | Safety limit on how many addresses a target list may expand to. Default 65536. `10.0.0.0/8` is refused unless you raise it. |

---

## 2. Host discovery

Before scanning ports, netscan checks whether the host is up. A host that does not answer is
skipped (and not shown in the report). Discovery uses three signals together: an ICMP echo
(ping), TCP connection attempts to common ports (443, 80, 22, 445, 3389, 8080, 25, 21; a
connection *or* a refusal proves the host is alive) and the kernel ARP cache (local network only).

| Flag | What it does |
|---|---|
| `-sn` | **Discovery only.** List which hosts are up and stop. No ports are scanned and no analysis flags apply. Good for "who is on my network?". |
| `-Pn` | **Skip discovery.** Treat every target as up and scan it anyway. Use it when a host blocks ping and the common ports, otherwise it is skipped as "down". Slower on dead addresses. |
| `--no-icmp` | Do not send ICMP echo; use TCP and ARP only. Use when ICMP is filtered or you want fewer packet types. |

---

## 3. Scan techniques

If you give no technique flag, netscan uses a **SYN scan when it can** (Linux and root) and a
**connect scan otherwise**.

| Flag | What it does |
|---|---|
| `-sT` | **TCP connect scan.** Opens a full connection to each port using the normal OS network stack. Needs no special privileges and works everywhere; slightly noisier in target logs because the connection completes. |
| `-sS` | **TCP SYN scan** ("half-open"). Sends a SYN and reads the reply without completing the handshake. Faster and quieter than connect scan. Needs **Linux + root** (`sudo netscan -sS ...`). If it is unavailable netscan prints a note and falls back to connect scan. IPv6 targets always use connect scan. |
| `-sU` | **UDP scan.** Sends a protocol-specific probe (DNS, NTP, SNMP, TFTP, NetBIOS, SSDP, IPMI, memcached) to each port. States are `open` (got a reply), `closed` (ICMP port-unreachable) or `open\|filtered` (silence: could be open, could be filtered). On its own, `-sU` scans **only UDP**. Combine with `-sS` or `-sT` to scan both. |
| `-sV` | **Service and version detection.** Connects to every open port and identifies the service and its software version (banners, protocol probes, HTTP and TLS fingerprinting). Adds the VERSION column. Without it, SERVICE is only the usual name for the port number. |
| `-O` | **OS guess.** Estimates the operating system from the reply TTL, port pattern and (with `-sV`) banner hints, with a confidence percentage. The TTL needs root; without root and without `-sV` there may be too little evidence, and netscan says so. |

Combining: `-sS -sU` scans TCP with SYN and UDP together.

---

## 4. Ports

| Flag | What it does |
|---|---|
| `-p PORTS` | Ports to scan: `-p 22`, `-p 22,80,443`, `-p 1-1024`, `-p 22,8000-8100`. `-p-` (or `-p -`) means **all 65535 ports**. |
| `--top-ports N` | Scan the N most common ports. Netscan ranks about 110 well-known ports; if N is larger, the list is filled up with the lowest-numbered remaining ports. |
| `-F` | **Fast scan.** The 100 most common ports. |

With no port flag, netscan scans the **top 1000** ports (TCP). For `-sU` with no port flag it
uses a short list of 15 UDP ports that are commonly exposed or answer meaningfully:
53, 67, 69, 111, 123, 137, 161, 500, 514, 623, 1194, 1900, 4500, 5353, 11211. If you give
`-p` or `--top-ports` together with `-sU`, those ports are used for UDP too.

---

## 5. Analysis: CVEs, checks, risk

These are the flags that go beyond nmap. All are **off by default**.

| Flag | What it does |
|---|---|
| `--cve`, `--vuln` | **CVE detection.** Compares each detected software version with a built-in list of known vulnerabilities and lists the matches. Turns on `-sV`. Matching is by version, so if a server hides its version (for example `Server: Apache` with no number) there is nothing to compare, and netscan prints a note such as `CVE matching skipped on 80/tcp`. |
| `-sC`, `--checks` | **Misconfiguration checks.** See the list below. Turns on `-sV`. |
| `--risk` | **Risk scoring.** Adjusts each finding's score (exploit known, confidence) and adds a 0-100 risk score and rating per host, plus a "Highest risk" line. If you gave neither `--cve` nor `-sC`, it turns both on, because it needs findings to score. How the numbers are made is in section 9. |
| `--traceroute` | **Network path.** Lists each hop (router) between you and the target with its latency and hostname. Uses `tracert` on Windows and `traceroute` on Linux/macOS; if that tool is missing, Linux with root uses a built-in implementation. Many routers do not answer and show as `* (no reply)`; that is normal. |
| `-A` | **Everything:** `-sV -O -sC --cve --risk --traceroute`. |
| `--light` | Use fewer probes during version detection (skips the Redis, memcached and MongoDB probes). Faster and quieter, a little less accurate on unusual ports. Turns on `-sV`. |
| `--online` | `--cve` plus live lookups in the **NVD** (US National Vulnerability Database) for each detected product and version, on top of the built-in list. Needs internet. Without an API key NVD allows only 5 requests per 30 seconds, so expect about 6.5 s per distinct product/version. Answers are cached for 24 h in `~/.cache/netscan/nvd.json`. |
| `--nvd-key KEY` | NVD API key (free from nvd.nist.gov); makes `--online` much faster. Can also be set as the `NVD_API_KEY` environment variable. |
| `--cve-db FILE` | Load extra CVE entries from a JSON file (turns on `--cve`). Can be given several times. Format: see `netscan/data/cves.json`. |
| `--no-rdns` | Do not look up hostnames for the IPs (reverse DNS). Faster on big scans. This one is on by default, like in nmap. |

### What `-sC` / `--checks` looks at

* **Risky services reachable from the network:** Telnet, SMB, RDP, VNC, databases (MySQL, PostgreSQL, SQL Server, Oracle), NFS, rpcbind, rsync, AJP, IPMI, TFTP, Docker API.
* **Services open without authentication:** Redis, memcached, Elasticsearch, Docker API, VNC, SNMP with the `public` community.
* **SSH:** weak key-exchange, ciphers, MACs, DSA host keys, and the Terrapin attack (CVE-2023-48795).
* **TLS:** expired or not-yet-valid certificate, certificate about to expire, self-signed, weak signature (SHA-1/MD5), RSA key under 2048 bits, deprecated protocol or weak cipher actually negotiated, and whether the server still accepts TLS 1.0/1.1 (if your local OpenSSL cannot speak those versions the result is inconclusive and nothing is reported).
* **Web:** missing security headers (on HTML pages), cookies without HttpOnly/Secure, directory listing, default server pages, and a few well-known sensitive paths: `/.git/HEAD`, `/.env`, `/server-status`, `/phpinfo.php`, `/console` (Werkzeug debugger). A path is reported only if the response really looks like the real thing.
* **Hidden versions:** when a web server hides its version in the `Server:` header, netscan also reads the version from the server's own error pages (a 404 page and a bad-request page often print `Apache/2.4.41` or `nginx/1.18.0`). For SSH servers without a version it estimates a minimum OpenSSH release from the algorithms offered (shown as `version estimated >= 9.6 from algorithms`; this estimate is **not** used for CVE matching). A server that really prints nothing anywhere cannot be identified exactly by any scanner; netscan then says so in a `note:` line instead of guessing.
* **Anonymous FTP:** tries `USER anonymous` and reports if the server lets you in.
* **Service details** (printed under the port table as `details` blocks):
  * *Web:* page title, redirects (followed only when they stay on the same target; otherwise printed as "not followed"), allowed HTTP methods (`OPTIONS`; `TRACE`, `PUT`, `DELETE` ... are reported as findings), `robots.txt` entries, and detected technologies (WordPress, PHP, jQuery, Cloudflare ...).
  * *TLS:* certificate subject, issuer, validity, key, signature and names; which TLS versions (1.0 to 1.3) the server accepts; whether HTTP/2 is offered.
  * *SMTP:* the capabilities from `EHLO`, a finding if `STARTTLS` is not offered, and if `VRFY`/`EXPN` are enabled.

These checks send a few extra requests, but none of them exploit anything, guess passwords or send
attack payloads.

---

## 6. Timing and performance

| Flag | What it does |
|---|---|
| `-T0` ... `-T5` | Timing template. Higher is faster but louder and less reliable on slow or lossy networks. Default `-T3`. |
| `--timeout SECONDS` | Override the per-probe timeout of the template. |
| `--retries N` | Override how many times an unanswered probe is repeated. |
| `--max-rate N` | Maximum SYN packets per second (`-sS` only). Default 5000. Lower it to be gentler on the network. |

| Template | Name | Timeout | Retries | Parallel probes per host | Hosts at once |
|---|---|---|---|---|---|
| `-T0` | paranoid | 6.0 s | 3 | 10 | 1 |
| `-T1` | sneaky | 4.0 s | 3 | 30 | 2 |
| `-T2` | polite | 2.5 s | 2 | 100 | 4 |
| `-T3` | normal (default) | 1.5 s | 1 | 300 | 16 |
| `-T4` | aggressive | 1.0 s | 1 | 600 | 32 |
| `-T5` | insane | 0.6 s | 0 | 1000 | 64 |

Use `-T4` on a fast LAN. Use `-T2` or lower over slow links or on fragile devices.

---

## 7. Output

By default the report is printed to the terminal. What it contains depends on the analysis flags
(section 0). These flags control the format and also save it.

| Flag | What it does |
|---|---|
| `-oN FILE` | Save the normal text report (no colours). |
| `-oJ FILE` | Save a **JSON** report. This is the format `--diff` reads, and the best one for scripts. It records which analysis flags were used. |
| `-oC FILE` | Save a **CSV** report: one row per port per finding. Opens in Excel/LibreOffice. |
| `-oG FILE` | Save a **grepable** report in nmap's style: one line per host. |
| `-v` | Verbose: for every finding also show the detail, how to fix it, and a reference link. Only has an effect together with `--cve` or `-sC`. |
| `--reason` | Add a REASON column to the port table (why the port is in that state: `syn-ack`, `conn-refused`, `no-response`, ...). |
| `--show-all` | List closed and filtered ports too. Normally only open ports are shown, with a count of the rest. |
| `-q` | Quiet: no progress messages on stderr. The report still prints. |
| `--no-color` | Plain text, no colours. Colours are also off when output is not a terminal or the `NO_COLOR` variable is set. |
| `--fail-on LEVEL` | Exit with status 2 if any finding reaches `low`, `medium`, `high` or `critical`. For scripts and CI. It needs findings, so it turns on `--cve` and `-sC` if you chose neither. |

For `-oJ`, `-oC` and `-oG` you can use `-` as the file name to write to the terminal instead; the
normal text report is then left out so the output stays machine-readable
(`netscan -oJ - -q 10.0.0.5 | jq .`).

---

## 8. Other commands

| Flag | What it does |
|---|---|
| `--diff OLD NEW` | Compare two JSON reports and show what changed: new hosts, hosts that vanished, ports opened or closed, and, when both reports were made with the matching flags, version changes, new and resolved findings and risk changes. Anything that cannot be compared fairly is listed at the end. Exit status 3 if something changed, 0 if not. Needs no target. Typical use: scan weekly with `-oJ` and diff against last week. |
| `--lookup PRODUCT VERSION` | Look up known CVEs for a product/version in the built-in database without scanning, e.g. `netscan --lookup openssh 8.9p1`. |
| `--no-banner` | Do not print the netscan logo at the start of a scan (`-q` also hides it). The logo goes to stderr, so it never ends up in piped or saved output. |
| `--manual` | Print this manual. |
| `--version` | Print the version. |
| `-h`, `--help` | Short help with examples. |

---

## 9. Reading the output

A bare scan prints only the port table. With `-A` (everything) a host looks like this
(abbreviated; a real scan lists every finding):

```
Host 192.168.1.10 (router.lan)
  up via icmp+tcp, 0.4 ms
  OS guess: Linux / Unix-like (Ubuntu) (84%)          <- -O
  Risk: 88/100 CRITICAL                               <- --risk

  PORT      STATE  SERVICE  VERSION                   <- VERSION: -sV
  22/tcp    open   ssh      openssh 8.9p1 (Ubuntu-3ubuntu0.1)
  6379/tcp  open   redis    redis 5.0.7

  80/tcp details                                      <- -sC
    | Page title: Welcome  (HTTP 200)
    | Methods: GET, HEAD, OPTIONS
    | Technologies: PHP

  Route to target (traceroute, reached)               <- --traceroute
        1  192.168.1.1         0.4 ms
      2-3  * (no reply)
        4  13.205.0.1         12.1 ms

  Findings (2)                                        <- --cve and/or -sC
    CRITICAL  9.8  redis-no-auth   6379/tcp  Redis accepts commands without authentication ...
    MEDIUM    4.0  CVE-2024-6387   22/tcp    OpenSSH 'regreSSHion' ... [low confidence]
  note: CVE matching skipped on 80/tcp: no software version detected ...
```

**Port states**

| State | Meaning |
|---|---|
| `open` | A service answered. |
| `closed` | The host answered but nothing listens there (shown only with `--show-all`). |
| `filtered` | No answer, probably a firewall (shown only with `--show-all`). |
| `open\|filtered` | UDP only: no reply, so it could be open or filtered. |

**Findings** are sorted worst first. Each line shows severity, score (0-10), the CVE or check ID,
the port, and a description. Without `--risk` the score is the plain CVSS-style base score of the
issue; with `--risk` it is the adjusted score described below.

* **`[exploit public]`**: working exploit code is publicly known.
* **`[low confidence]`**: the match rests on the version string only, and the build looks
  distribution-packaged (Ubuntu, Debian, Red Hat ...). Distributions often fix security bugs without
  changing the version number, so the issue may already be patched. Check the package changelog
  before treating it as real.
* **"exploitable only with: ..."** (in `-v` detail): the CVE needs a specific module or setting
  that netscan cannot see from outside.
* **`note:` lines** explain what was skipped or could not be determined (for example no version
  was found, or not enough evidence for an OS guess).

CVE findings mean "this version is in the affected range", **not** "this was exploited".

**Severity:** critical 9.0-10, high 7.0-8.9, medium 4.0-6.9, low below 4.0.

**Risk: NOT RATED** means netscan had nothing to judge the host by: no findings, and CVE matching was
impossible (for example every service hides its version). It does **not** mean the host is safe.
`Risk: 12/100 LOW (partial: ...)` means a score was computed but part of the analysis could not run.

**What `--risk` changes:** each finding's score gets +1 if a public exploit is known (max 10), then is
multiplied by 1.0 for high confidence, 0.85 for medium (needs a specific module/config) and 0.5 for
low confidence. The host risk (0-100) combines all adjusted scores so one critical issue dominates
but many smaller ones still add up. Rating: 80+ critical, 60+ high, 35+ medium, 10+ low,
otherwise minimal.

---

## 10. Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | Error (bad target, bad port spec, unreadable file, ...). |
| 2 | `--fail-on` threshold reached. (Command-line usage mistakes also exit with 2, with a usage message on stderr.) |
| 3 | `--diff` found differences. |
| 130 | Interrupted with Ctrl-C. |

---

## 11. Which flags need root?

| Needs root (Linux) | Works without root |
|---|---|
| `-sS` SYN scan | `-sT` connect scan (the fallback) |
| Reply TTL from raw ICMP (without root, `-O` asks the system `ping` tool for the TTL instead) | `-sU` UDP scan, `-sn`, discovery over TCP |
| | `-sV`, `--cve`, `-sC`, `--risk`, all output formats |

Run `sudo netscan ...` when you want SYN scans. Without root netscan still works, using connect scans.

---

## 12. Recipes

```bash
netscan 192.168.1.10                         # open ports only
netscan -sV 192.168.1.10                     # + services and versions
netscan -sV --cve 192.168.1.10               # + known CVEs for those versions
netscan -sV -sC 192.168.1.10                 # + misconfiguration checks
netscan -sV -sC --risk 192.168.1.10          # + scores
netscan -A -v 192.168.1.10                   # everything, with fixes and references
netscan -sn 192.168.1.0/24                   # who is up on the network?
sudo netscan -sS -p- -T4 192.168.1.10        # all 65535 ports, fast SYN scan
netscan -F 192.168.1.0/24                    # quick sweep of a whole subnet (top 100 ports)
netscan -O 192.168.1.10                      # just the OS guess, plus ports
netscan -sU -p 53,123,161 192.168.1.10       # UDP: DNS, NTP, SNMP
netscan -Pn 192.168.1.10                     # host ignores ping? scan it anyway
netscan -p 22,80,443 -iL hosts.txt           # targets from a file
netscan --exclude 192.168.1.1 192.168.1.0/24 # skip the router
netscan -A -oJ week1.json 10.0.0.0/24        # save results ...
netscan -A -oJ week2.json 10.0.0.0/24        # ... scan again later ...
netscan --diff week1.json week2.json         # ... and see what changed
netscan --fail-on high -q 10.0.0.5           # CI gate: exit 2 if anything high or worse
netscan -oJ - -q -sV 10.0.0.5 | jq '.hosts[].ports[].version'   # pipe JSON to other tools
netscan --lookup apache 2.4.49               # CVEs for a version, no scan
netscan --online --nvd-key KEY 10.0.0.5      # also query NVD
```

---

## 13. Files and environment

| Item | Purpose |
|---|---|
| `~/.cache/netscan/nvd.json` | Cache of NVD answers used by `--online` (honours `XDG_CACHE_HOME`). Safe to delete. |
| `NVD_API_KEY` | Environment variable alternative to `--nvd-key`. |
| `NO_COLOR` | If set, output has no colours. |
| `netscan/data/cves.json` | Built-in CVE list (45 curated entries). Scores were entered by hand: verify against NVD before quoting them in a report. |

## 14. Limitations worth remembering

* The built-in CVE list is small. Use `--online` or `--cve-db` for wider coverage.
* CVE matching is version-based; it never tests whether a bug is actually exploitable. If a server
  hides its version, no CVEs can be matched for it.
* OS detection is a rough guess from TTL and banners, not nmap-grade fingerprinting.
* UDP results are uncertain by nature; Linux hosts rate-limit the "port closed" replies.
* Tested on Linux only. IPv6 is untested. The Windows code paths (`tracert`, `ping`) are written
  but were not run on a real Windows machine.
