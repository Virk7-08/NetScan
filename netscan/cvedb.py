"""Offline CVE matching against the bundled (and optional user-supplied) database."""
from __future__ import annotations

import json
from pathlib import Path

from .models import Finding
from .versions import in_any_range

BUNDLED = Path(__file__).parent / "data" / "cves.json"

# Products that appear under several names in banners / headers.
ALIASES = {
    "apache-httpd": "apache", "httpd": "apache", "apache-coyote": "tomcat",
    "microsoft-iis": "iis", "pure-ftpd": "pureftpd", "mariadb": "mariadb",
}

DISTRO_NOTE = ("vendor-packaged build (version string suggests a Linux distribution): fixes are often "
               "backported without a version bump - check the package changelog before treating as exploitable")


class CveDb:
    def __init__(self, entries: list[dict] | None = None):
        self.entries: list[dict] = entries or []
        self._by_product: dict[str, list[dict]] = {}
        for e in self.entries:
            for p in e.get("products", []):
                self._by_product.setdefault(p, []).append(e)

    @classmethod
    def load(cls, extra: list[str] | None = None) -> "CveDb":
        entries = list(json.loads(BUNDLED.read_text(encoding="utf-8"))["cves"])
        for path in extra or []:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            entries.extend(data["cves"] if isinstance(data, dict) else data)
        return cls(entries)

    def __len__(self) -> int:
        return len(self.entries)

    def match(self, product: str | None, version: str | None, *, distro: bool = False,
              os_names: tuple[str, ...] = (), port: int | None = None, proto: str = "tcp") -> list[Finding]:
        if not product or not version:
            return []
        product = ALIASES.get(product.lower(), product.lower())
        out: list[Finding] = []
        for e in self._by_product.get(product, []):
            try:
                if not in_any_range(version, e["ranges"]):
                    continue
            except ValueError:
                continue
            confidence = "high"
            detail = f"{product} {version} falls in the affected range"
            if e.get("requires"):
                confidence = "medium"
                detail += f"; exploitable only with: {e['requires']}"
            req_os = e.get("os")
            if req_os:
                joined = " ".join(os_names).lower()
                if joined and req_os not in joined:
                    continue                       # OS known and not the required one
                if not joined:
                    confidence = "low"
                    detail += f"; target OS unknown (needs {req_os})"
            if distro:
                confidence = "low"
                detail += ". " + DISTRO_NOTE
            out.append(Finding(
                id=e["id"], cve=e["id"], title=e["title"], score=float(e["score"]),
                category="cve", detail=detail, port=port, proto=proto,
                exploit_public=bool(e.get("exploit_public")), confidence=confidence,
                fix=e.get("fix", ""), references=[f"https://nvd.nist.gov/vuln/detail/{e['id']}"],
                source="offline",
            ))
        return out
