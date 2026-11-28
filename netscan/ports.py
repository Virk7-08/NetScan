"""Port specs, common-port lists and service names."""
from __future__ import annotations

import socket

# Common TCP ports, ordered roughly by how often they are found open.
TOP_TCP = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723,
    111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001,
    10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554, 26, 1433, 49152,
    2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153, 8081, 2049,
    88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543,
    544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432,
    1900, 3986, 13, 1029, 9, 5051, 6646, 49157, 1028, 873, 1755, 2717, 4899, 9100,
    119, 37,
    # extras that matter for exposure checks but are not in the classic top 100
    6379, 9200, 11211, 27017, 2375, 5985, 5601, 15672, 1883, 5672, 7001, 9090,
]

# Default UDP ports: only services that answer meaningfully or are risky when exposed.
TOP_UDP = [53, 67, 69, 111, 123, 137, 161, 500, 514, 623, 1194, 1900, 4500, 5353, 11211]

SERVICES = {
    7: "echo", 9: "discard", 13: "daytime", 20: "ftp-data", 21: "ftp", 22: "ssh",
    23: "telnet", 25: "smtp", 26: "rsftp", 37: "time", 53: "domain", 67: "dhcps",
    68: "dhcpc", 69: "tftp", 79: "finger", 80: "http", 81: "http-alt", 88: "kerberos",
    106: "pop3pw", 110: "pop3", 111: "rpcbind", 113: "ident", 119: "nntp",
    123: "ntp", 135: "msrpc", 137: "netbios-ns", 138: "netbios-dgm",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 162: "snmptrap", 179: "bgp",
    389: "ldap", 427: "svrloc", 443: "https", 445: "microsoft-ds", 465: "smtps",
    500: "isakmp", 513: "login", 514: "shell", 515: "printer", 543: "klogin",
    544: "kshell", 548: "afp", 554: "rtsp", 587: "submission", 623: "ipmi",
    631: "ipp", 636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s",
    1080: "socks", 1194: "openvpn", 1433: "ms-sql-s", 1434: "ms-sql-m",
    1521: "oracle", 1723: "pptp", 1883: "mqtt", 1900: "upnp", 2049: "nfs",
    2121: "ftp-alt", 2375: "docker", 2376: "docker-tls", 3128: "squid-http",
    3306: "mysql", 3389: "ms-wbt-server", 4500: "ipsec-nat-t", 5060: "sip",
    5353: "mdns", 5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc",
    5985: "wsman", 5986: "wsmans", 6379: "redis", 7001: "weblogic", 8000: "http-alt",
    8008: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
    8888: "http-alt", 9000: "cslistener", 9090: "zeus-admin", 9200: "elasticsearch",
    9300: "elasticsearch-nodes", 10000: "webmin", 11211: "memcached",
    15672: "rabbitmq-mgmt", 27017: "mongodb",
}


def service_name(port: int, proto: str = "tcp") -> str:
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return "unknown"


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,8000-8100' or '-' (all ports). Order is preserved, duplicates dropped."""
    spec = spec.strip()
    if spec in ("-", "all"):
        return list(range(1, 65536))
    out: list[int] = []
    seen: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, _, hi_s = part.partition("-")
            lo = int(lo_s) if lo_s else 1
            hi = int(hi_s) if hi_s else 65535
        else:
            lo = hi = int(part)
        if not (1 <= lo <= hi <= 65535):
            raise ValueError(f"invalid port range {part!r}")
        for p in range(lo, hi + 1):
            if p not in seen:
                seen.add(p)
                out.append(p)
    if not out:
        raise ValueError("empty port specification")
    return out


def top_ports(n: int, proto: str = "tcp") -> list[int]:
    """First n common ports. Beyond the built-in list this pads with the lowest unused ports."""
    base = list(dict.fromkeys(TOP_TCP if proto == "tcp" else TOP_UDP))
    if n <= len(base):
        return base[:n]
    have = set(base)
    for p in range(1, 65536):
        if len(base) >= n:
            break
        if p not in have:
            base.append(p)
    return base
