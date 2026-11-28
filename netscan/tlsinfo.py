"""Minimal X.509 DER reader (stdlib has no public decoder for unverified certs)."""
from __future__ import annotations

import datetime as dt

_OIDS = {
    "2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C",
}
_SIGALGS = {
    "1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.113549.1.1.10": "rsassa-pss",
    "1.2.840.10045.4.1": "ecdsa-sha1", "1.2.840.10045.4.3.2": "ecdsa-sha256",
    "1.2.840.10045.4.3.3": "ecdsa-sha384", "1.2.840.10045.4.3.4": "ecdsa-sha512",
    "1.3.101.112": "ed25519",
}
_CURVES = {"1.2.840.10045.3.1.7": ("EC", 256), "1.3.132.0.34": ("EC", 384), "1.3.132.0.35": ("EC", 521)}
WEAK_SIG = ("md5", "sha1")


class DerError(ValueError):
    pass


def _tlv(buf: bytes, pos: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end)."""
    if pos + 2 > len(buf):
        raise DerError("truncated")
    tag, ln = buf[pos], buf[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise DerError("bad length")
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + ln > len(buf):
        raise DerError("length past end")
    return tag, pos, pos + ln


def _children(buf: bytes, start: int, end: int):
    pos = start
    while pos < end:
        tag, cs, ce = _tlv(buf, pos)
        yield tag, cs, ce, pos
        pos = ce


def _oid(buf: bytes, s: int, e: int) -> str:
    if e <= s:
        return ""
    first = buf[s]
    parts = [first // 40, first % 40]
    val = 0
    for b in buf[s + 1:e]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return ".".join(map(str, parts))


def _time(buf: bytes, tag: int, s: int, e: int) -> dt.datetime:
    txt = buf[s:e].decode("ascii", "replace").rstrip("Z")
    fmt = "%y%m%d%H%M%S" if tag == 0x17 else "%Y%m%d%H%M%S"
    return dt.datetime.strptime(txt[:14 if tag == 0x18 else 12], fmt).replace(tzinfo=dt.timezone.utc)


def _name(buf: bytes, s: int, e: int) -> dict[str, str]:
    out: dict[str, str] = {}
    for _t, rs, re_, _p in _children(buf, s, e):                 # RDN (SET)
        for _t2, as_, ae, _p2 in _children(buf, rs, re_):        # AttributeTypeAndValue (SEQ)
            kids = list(_children(buf, as_, ae))
            if len(kids) == 2:
                key = _OIDS.get(_oid(buf, kids[0][1], kids[0][2]))
                if key and key not in out:
                    out[key] = buf[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
    return out


def _key_info(buf: bytes, s: int, e: int) -> tuple[str, int]:
    kids = list(_children(buf, s, e))
    algo = list(_children(buf, kids[0][1], kids[0][2]))
    algo_oid = _oid(buf, algo[0][1], algo[0][2])
    if algo_oid == "1.2.840.113549.1.1.1":                       # RSA
        bs, be = kids[1][1] + 1, kids[1][2]                       # skip unused-bits byte
        _t, ss, se = _tlv(buf, bs)
        _t, ns, ne = _tlv(buf, ss)
        n = buf[ns:ne].lstrip(b"\x00")
        bits = (len(n) - 1) * 8 + n[0].bit_length() if n else 0
        return "RSA", bits
    if algo_oid == "1.2.840.10045.2.1" and len(algo) > 1:        # EC
        return _CURVES.get(_oid(buf, algo[1][1], algo[1][2]), ("EC", 0))
    if algo_oid == "1.3.101.112":
        return "Ed25519", 256
    return algo_oid or "unknown", 0


def parse_certificate(der: bytes) -> dict:
    """Parse the fields scanners care about. Raises DerError on malformed input."""
    _t, cs, ce = _tlv(der, 0)
    top = list(_children(der, cs, ce))
    tbs_s, tbs_e = top[0][1], top[0][2]
    fields = list(_children(der, tbs_s, tbs_e))
    i = 1 if fields[0][0] == 0xA0 else 0                         # skip [0] version
    # fields[i]=serial, i+1=sigalg, i+2=issuer, i+3=validity, i+4=subject, i+5=spki
    sig_oid = _oid(der, *list(_children(der, fields[i + 1][1], fields[i + 1][2]))[0][1:3])
    issuer_raw = der[fields[i + 2][3]:fields[i + 2][2]]
    subject_raw = der[fields[i + 4][3]:fields[i + 4][2]]
    vt = list(_children(der, fields[i + 3][1], fields[i + 3][2]))
    not_before = _time(der, vt[0][0], vt[0][1], vt[0][2])
    not_after = _time(der, vt[1][0], vt[1][1], vt[1][2])
    key_type, key_bits = _key_info(der, fields[i + 5][1], fields[i + 5][2])

    sans: list[str] = []
    for tag, s, e, _p in fields[i + 6:]:
        if tag != 0xA3:                                          # [3] extensions
            continue
        _t, es, ee = _tlv(der, s)
        for _t2, xs, xe, _p2 in _children(der, es, ee):          # each Extension
            parts = list(_children(der, xs, xe))
            if _oid(der, parts[0][1], parts[0][2]) != "2.5.29.17":
                continue
            octet = parts[-1]                                    # extnValue
            _t3, gs, ge = _tlv(der, octet[1])
            for gtag, a, b, _p3 in _children(der, gs, ge):
                if gtag == 0x82:
                    sans.append(der[a:b].decode("ascii", "replace"))
    sigalg = _SIGALGS.get(sig_oid, sig_oid)
    now = dt.datetime.now(dt.timezone.utc)
    return {
        "subject": _name(der, fields[i + 4][1], fields[i + 4][2]),
        "issuer": _name(der, fields[i + 2][1], fields[i + 2][2]),
        "self_signed": issuer_raw == subject_raw,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": (not_after - now).days,
        "expired": not_after < now,
        "not_yet_valid": not_before > now,
        "sig_alg": sigalg,
        "weak_sig": any(w in sigalg.lower() for w in WEAK_SIG),
        "key_type": key_type,
        "key_bits": key_bits,
        "sans": sans,
    }
