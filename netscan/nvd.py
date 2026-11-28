"""Optional online CVE lookup against the NVD 2.0 REST API (--online).

Uses CPE names built from the detected product/version. Results are cached on disk so
repeat scans do not hit the public rate limit (5 requests / 30 s without an API key).
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .models import Finding

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "netscan" / "nvd.json"
CACHE_TTL = 24 * 3600

# product -> (vendor, cpe product)
CPE = {
    "openssh": ("openbsd", "openssh"), "apache": ("apache", "http_server"), "nginx": ("nginx", "nginx"),
    "tomcat": ("apache", "tomcat"), "openssl": ("openssl", "openssl"), "vsftpd": ("beasts", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"), "dropbear": ("dropbear_ssh_project", "dropbear_ssh"),
    "libssh": ("libssh", "libssh"), "exim": ("exim", "exim"), "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"), "memcached": ("memcached", "memcached"), "redis": ("redis", "redis"),
    "elasticsearch": ("elastic", "elasticsearch"), "webmin": ("webmin", "webmin"),
    "php": ("php", "php"), "dnsmasq": ("thekelleys", "dnsmasq"), "lighttpd": ("lighttpd", "lighttpd"),
    "postfix": ("postfix", "postfix"), "sendmail": ("sendmail", "sendmail"), "dovecot": ("dovecot", "dovecot"),
    "jetty": ("eclipse", "jetty"), "docker": ("docker", "docker"), "iis": ("microsoft", "internet_information_services"),
}


def cpe_name(product: str, version: str) -> str | None:
    vp = CPE.get(product)
    if not vp:
        return None
    ver, update = version, "*"
    m = re.match(r"^(\d+(?:\.\d+)*)(p\d+)$", version)       # OpenSSH 8.9p1 -> 8.9 / p1
    if m:
        ver, update = m.group(1), m.group(2)
    return f"cpe:2.3:a:{vp[0]}:{vp[1]}:{ver}:{update}:*:*:*:*:*:*"


def _load_cache() -> dict:
    try:
        return json.loads(CACHE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_cache(cache: dict) -> None:
    try:
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        CACHE.write_text(json.dumps(cache), encoding="utf-8")
    except OSError:
        pass


def parse_response(doc: dict) -> list[dict]:
    out = []
    for item in doc.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cid = cve.get("id")
        if not cid:
            continue
        score = None
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
            metrics = cve.get("metrics", {}).get(key)
            if metrics:
                score = metrics[0]["cvssData"]["baseScore"]
                break
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append({"id": cid, "score": score, "title": desc.split(". ")[0][:200] or cid,
                    "kev": bool(cve.get("cisaExploitAdd"))})
    return out


class NvdClient:
    def __init__(self, api_key: str | None = None, timeout: float = 20.0):
        self.api_key = api_key or os.environ.get("NVD_API_KEY")
        self.timeout = timeout
        self.delay = 0.7 if self.api_key else 6.5
        self.cache = _load_cache()
        self._last = 0.0
        self.errors: list[str] = []

    def lookup(self, product: str, version: str) -> list[dict]:
        cpe = cpe_name(product, version)
        if not cpe:
            return []
        hit = self.cache.get(cpe)
        if hit and time.time() - hit["t"] < CACHE_TTL:
            return hit["v"]
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0 and self._last:
            time.sleep(wait)
        url = f"{API}?{urllib.parse.urlencode({'cpeName': cpe, 'isVulnerable': ''})}"
        req = urllib.request.Request(url, headers={"User-Agent": "netscan/1.0"})
        if self.api_key:
            req.add_header("apiKey", self.api_key)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                vulns = parse_response(json.load(resp))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            self.errors.append(f"{product} {version}: {exc}")
            return []
        finally:
            self._last = time.monotonic()
        self.cache[cpe] = {"t": time.time(), "v": vulns}
        _save_cache(self.cache)
        return vulns

    def findings(self, product: str, version: str, *, known: set[str], distro: bool,
                 port: int | None, proto: str = "tcp") -> list[Finding]:
        out = []
        for v in self.lookup(product, version):
            if v["id"] in known or v["score"] is None:
                continue
            out.append(Finding(
                id=v["id"], cve=v["id"], title=v["title"], score=float(v["score"]), category="cve",
                detail=f"NVD lists {product} {version} as affected" + (
                    " (vendor-packaged build: may be backported)" if distro else ""),
                port=port, proto=proto, exploit_public=v["kev"],
                confidence="low" if distro else "medium",
                references=[f"https://nvd.nist.gov/vuln/detail/{v['id']}"], source="nvd"))
        return out
