"""SSH KEXINIT parsing and weak-algorithm assessment (no authentication involved)."""
from __future__ import annotations

KEX_FIELDS = ["kex", "host_key", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
              "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]


def packet_complete(buf: bytes) -> bool:
    if len(buf) < 5:
        return False
    plen = int.from_bytes(buf[:4], "big")
    return plen > 35000 or len(buf) >= 4 + plen


def parse_kexinit(buf: bytes) -> dict[str, list[str]] | None:
    """buf = raw SSH binary packet starting at the packet_length field."""
    if len(buf) < 6:
        return None
    plen, pad = int.from_bytes(buf[:4], "big"), buf[4]
    if plen > 35000 or len(buf) < 4 + plen or plen < pad + 2:
        return None
    payload = buf[5:4 + plen - pad]
    if not payload or payload[0] != 20 or len(payload) < 17:
        return None
    pos, out = 17, {}
    for name in KEX_FIELDS:
        if pos + 4 > len(payload):
            return None
        n = int.from_bytes(payload[pos:pos + 4], "big")
        pos += 4
        if pos + n > len(payload):
            return None
        raw = payload[pos:pos + n].decode("ascii", "replace")
        out[name] = raw.split(",") if raw else []
        pos += n
    return out


def assess(kex: dict[str, list[str]]) -> list[dict]:
    """Return weak-crypto findings: [{id, title, score, detail, fix}]."""
    algs = lambda *k: {a for key in k for a in kex.get(key, [])}  # noqa: E731
    ciphers, macs, kexes, hostkeys = algs("enc_c2s", "enc_s2c"), algs("mac_c2s", "mac_s2c"), algs("kex"), algs("host_key")
    out: list[dict] = []

    weak_kex = sorted(a for a in kexes if a in (
        "diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1"))
    if weak_kex:
        sev = 5.3 if "diffie-hellman-group1-sha1" in weak_kex else 3.7
        out.append({"id": "ssh-weak-kex", "score": sev,
                    "title": "SSH offers weak key-exchange algorithms",
                    "detail": ", ".join(weak_kex),
                    "fix": "Remove SHA-1 / group1 key exchanges from KexAlgorithms."})
    if "ssh-dss" in hostkeys:
        out.append({"id": "ssh-weak-hostkey", "score": 4.3, "title": "SSH host key type ssh-dss (DSA, 1024-bit) offered",
                    "detail": "ssh-dss", "fix": "Disable DSA host keys; use ed25519 or rsa-sha2-*."})
    weak_c = sorted(c for c in ciphers if c.startswith(("3des", "arcfour", "blowfish", "cast128", "des-")))
    cbc = sorted(c for c in ciphers if c.endswith("-cbc") and c not in weak_c)
    if weak_c:
        out.append({"id": "ssh-weak-cipher", "score": 5.3, "title": "SSH offers broken ciphers",
                    "detail": ", ".join(weak_c), "fix": "Restrict Ciphers to aes*-ctr/gcm and chacha20-poly1305."})
    elif cbc:
        out.append({"id": "ssh-cbc-cipher", "score": 3.7, "title": "SSH offers CBC-mode ciphers",
                    "detail": ", ".join(cbc), "fix": "Restrict Ciphers to aes*-ctr/gcm and chacha20-poly1305."})
    weak_m = sorted(m for m in macs if m.startswith(("hmac-md5", "hmac-sha1-96", "umac-64")))
    if weak_m:
        out.append({"id": "ssh-weak-mac", "score": 3.7, "title": "SSH offers weak MAC algorithms",
                    "detail": ", ".join(weak_m), "fix": "Restrict MACs to hmac-sha2-*-etm and umac-128-etm."})
    strict = "kex-strict-s-v00@openssh.com" in kexes
    etm_cbc = any(c.endswith("-cbc") for c in ciphers) and any(m.endswith("-etm@openssh.com") for m in macs)
    if not strict and ("chacha20-poly1305@openssh.com" in ciphers or etm_cbc):
        out.append({"id": "CVE-2023-48795", "score": 5.9,
                    "title": "SSH Terrapin prefix-truncation attack (CVE-2023-48795) - vulnerable cipher/MAC mix, no strict-kex",
                    "detail": "server lacks kex-strict-s-v00@openssh.com",
                    "fix": "Upgrade OpenSSH to 9.6+ (or vendor patch) on both ends."})
    return out
