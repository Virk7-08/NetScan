import json
import os
import ssl
import tempfile
import unittest

from netscan import cvedb, fingerprint, nvd, osguess, ports, report, risk, sshkex, targets, tlsinfo, versions
from netscan.models import Finding, HostResult, PortEntry, ScanReport
from tests.fake_services import _ssh_kexinit, make_cert


class VersionTests(unittest.TestCase):
    def test_ranges(self):
        cases = [
            ("9.7p1", ">=8.5,<9.8", True), ("9.8p1", ">=8.5,<9.8", False), ("8.4p1", ">=8.5,<9.8", False),
            ("7.7p1", "<7.8", True), ("1.0.1f", ">=1.0.1,<=1.0.1f", True), ("1.0.1g", ">=1.0.1,<=1.0.1f", False),
            ("1.0.2zc", ">=1.0.2,<1.0.2zd", True), ("1.0.2zd", ">=1.0.2,<1.0.2zd", False),
            ("2.4.9", "<=2.4.59", True), ("2.4.100", "<=2.4.59", False), ("2.4.49", "==2.4.49", True),
            ("9.3p1", "<9.3p2", True), ("9.3p2", "<9.3p2", False), ("1.3.3b", "<1.3.3c", True),
        ]
        for ver, spec, expected in cases:
            with self.subTest(ver=ver, spec=spec):
                self.assertEqual(versions.in_range(ver, spec), expected)

    def test_bad_clause_and_empty_version(self):
        with self.assertRaises(ValueError):
            versions.in_range("1.0", "~1.0")
        self.assertFalse(versions.in_range("", ">=1.0"))


class TargetPortTests(unittest.TestCase):
    def test_expansion_and_exclusion(self):
        got = [t.ip for t in targets.parse_targets(["10.0.0.0/30", "192.168.1.5-7", "127.0.0.1", "127.0.0.1"],
                                                    exclude=["192.168.1.6"])]
        self.assertEqual(got, ["10.0.0.1", "10.0.0.2", "192.168.1.5", "192.168.1.7", "127.0.0.1"])

    def test_limits_and_errors(self):
        with self.assertRaises(targets.TargetError):
            targets.parse_targets(["10.0.0.0/8"], limit=1000)
        with self.assertRaises(targets.TargetError):
            targets.parse_targets(["192.168.1.9-3"])

    def test_ports(self):
        self.assertEqual(ports.parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])
        self.assertEqual(len(ports.parse_ports("-")), 65535)
        self.assertEqual(len(ports.top_ports(1000)), 1000)
        self.assertEqual(len(set(ports.top_ports(1000))), 1000)
        for bad in ("0", "70000", "5-1", ""):
            with self.assertRaises(ValueError):
                ports.parse_ports(bad)


class FingerprintTests(unittest.TestCase):
    def test_ssh_distro_flag(self):
        info = fingerprint.identify_banner(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
        self.assertEqual((info.service, info.product, info.version), ("ssh", "openssh", "8.9p1"))
        self.assertTrue(info.distro)
        self.assertIn("Ubuntu Linux", info.os_hints)

    def test_plain_openssh_not_distro(self):
        self.assertFalse(fingerprint.identify_banner(b"SSH-2.0-OpenSSH_8.2p1\r\n").distro)

    def test_ftp_smtp_mysql(self):
        ftp = fingerprint.identify_banner(b"220 (vsFTPd 2.3.4)\r\n", 21)
        self.assertEqual((ftp.service, ftp.product, ftp.version), ("ftp", "vsftpd", "2.3.4"))
        smtp = fingerprint.identify_banner(b"220 mail.example.com ESMTP Exim 4.89 Thu\r\n", 25)
        self.assertEqual((smtp.service, smtp.product, smtp.version), ("smtp", "exim", "4.89"))
        payload = b"\x0a5.5.5-10.3.22-MariaDB\x00" + b"\x00" * 20
        my = fingerprint.identify_banner(len(payload).to_bytes(3, "little") + b"\x00" + payload)
        self.assertEqual((my.product, my.version), ("mariadb", "10.3.22"))

    def test_http_components(self):
        raw = (b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix) OpenSSL/1.0.1e PHP/5.3.3\r\n"
               b"Content-Type: text/html\r\n\r\n<title>Hi</title>")
        info = fingerprint.identify_http(fingerprint.parse_http(raw))
        self.assertEqual((info.product, info.version), ("apache", "2.4.49"))
        comps = {(c["product"], c["version"]) for c in info.components}
        self.assertIn(("openssl", "1.0.1e"), comps)
        self.assertIn(("php", "5.3.3"), comps)

    def test_garbage_is_not_identified(self):
        self.assertIsNone(fingerprint.identify_banner(b"\x00\x01\x02garbage"))
        self.assertIsNone(fingerprint.parse_http(b"NOT HTTP"))


class CryptoParsingTests(unittest.TestCase):
    def test_kexinit_and_assessment(self):
        kex = sshkex.parse_kexinit(_ssh_kexinit())
        self.assertIn("chacha20-poly1305@openssh.com", kex["enc_c2s"])
        ids = {f["id"] for f in sshkex.assess(kex)}
        self.assertIn("CVE-2023-48795", ids)
        self.assertIn("ssh-cbc-cipher", ids)

    def test_strict_kex_suppresses_terrapin(self):
        kex = sshkex.parse_kexinit(_ssh_kexinit())
        kex["kex"].append("kex-strict-s-v00@openssh.com")
        self.assertNotIn("CVE-2023-48795", {f["id"] for f in sshkex.assess(kex)})

    def test_truncated_kexinit(self):
        self.assertIsNone(sshkex.parse_kexinit(_ssh_kexinit()[:40]))

    def test_certificate(self):
        with tempfile.TemporaryDirectory() as d:
            pair = make_cert(d)
            if not pair:
                self.skipTest("openssl CLI not available")
            with open(pair[0]) as fh:
                cert = tlsinfo.parse_certificate(ssl.PEM_cert_to_DER_cert(fh.read()))
        self.assertEqual(cert["subject"]["CN"], "fake.test")
        self.assertTrue(cert["self_signed"])
        self.assertEqual((cert["key_type"], cert["key_bits"]), ("RSA", 2048))
        self.assertFalse(cert["expired"])
        self.assertIn(cert["days_left"], (29, 30))

    def test_malformed_der(self):
        with self.assertRaises(tlsinfo.DerError):
            tlsinfo.parse_certificate(b"\x30\x82\xff\xff")


class CveAndRiskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = cvedb.CveDb.load()

    def ids(self, *a, **kw):
        return {f.id for f in self.db.match(*a, **kw)}

    def test_matching(self):
        self.assertIn("CVE-2021-41773", self.ids("apache", "2.4.49"))
        self.assertNotIn("CVE-2021-41773", self.ids("apache", "2.4.58"))
        self.assertIn("CVE-2014-0160", self.ids("openssl", "1.0.1e"))
        self.assertNotIn("CVE-2014-0160", self.ids("openssl", "1.0.1g"))
        self.assertIn("CVE-2024-6387", self.ids("openssh", "8.9p1"))
        self.assertNotIn("CVE-2024-6387", self.ids("openssh", "9.8p1"))
        self.assertEqual(self.ids("nginx", None), set())
        self.assertEqual(self.ids("unknownprod", "1.0"), set())

    def test_distro_lowers_confidence(self):
        for f in self.db.match("apache", "2.4.49", distro=True):
            self.assertEqual(f.confidence, "low")

    def test_os_gating(self):
        self.assertEqual(self.ids("php", "8.2.5", os_names=("Ubuntu Linux",)), set())
        win = {f.id: f.confidence for f in self.db.match("php", "8.2.5", os_names=("Microsoft Windows",))}
        self.assertEqual(win.get("CVE-2024-4577"), "medium")

    def test_every_db_entry_is_well_formed(self):
        for e in self.db.entries:
            with self.subTest(cve=e["id"]):
                self.assertRegex(e["id"], r"^CVE-\d{4}-\d{4,}$")
                self.assertTrue(0 < e["score"] <= 10)
                for spec in e["ranges"]:
                    versions.in_range("1.0", spec)          # raises on a bad clause
                self.assertTrue(e["products"] and e["title"] and e["fix"])

    def test_extra_db(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"cves": [{"id": "CVE-2099-0001", "products": ["acme"], "ranges": ["<2.0"], "score": 8.0,
                                 "title": "t", "fix": "f"}]}, fh)
        try:
            db = cvedb.CveDb.load([fh.name])
            self.assertEqual([f.id for f in db.match("acme", "1.5")], ["CVE-2099-0001"])
        finally:
            os.unlink(fh.name)

    def test_risk_scoring(self):
        crit = Finding("a", "x", 9.8, "cve")
        low_conf = Finding("b", "y", 9.8, "cve", confidence="low")
        expl = Finding("c", "z", 9.8, "cve", exploit_public=True)
        self.assertEqual(risk.adjust(crit), 9.8)
        self.assertEqual(risk.adjust(low_conf), 4.9)
        self.assertEqual(risk.adjust(expl), 10.0)
        self.assertEqual(risk.host_score([]), 0)
        one = risk.host_score([Finding("a", "x", 5.3, "c", adjusted=5.3)])
        two = risk.host_score([Finding("a", "x", 5.3, "c", adjusted=5.3), Finding("b", "x", 5.3, "c", adjusted=5.3)])
        self.assertTrue(0 < one < two <= 100)
        self.assertEqual(risk.rating(85), "critical")
        self.assertEqual(risk.rating(5), "minimal")

    def test_nvd_helpers(self):
        self.assertEqual(nvd.cpe_name("openssh", "8.9p1"), "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*")
        self.assertIsNone(nvd.cpe_name("nosuchproduct", "1"))
        doc = {"vulnerabilities": [{"cve": {"id": "CVE-1", "descriptions": [{"lang": "en", "value": "A bug. More."}],
                                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}}]}
        self.assertEqual(nvd.parse_response(doc)[0]["score"], 7.5)

    def test_os_guess(self):
        guess = osguess.guess_os(128, None, [], [])
        self.assertEqual(guess[0]["name"], "Microsoft Windows")
        guess = osguess.guess_os(63, None, [], ["Ubuntu Linux"])
        self.assertIn("Ubuntu", guess[0]["name"])
        self.assertEqual(osguess.guess_os(None, None, [], []), [])


class ReportTests(unittest.TestCase):
    def make(self, ports_, findings):
        h = HostResult(ip="10.0.0.1", ports_scanned=10, ports=ports_, findings=findings)
        h.risk_score, h.risk_rating = 50, "medium"
        return ScanReport("netscan", "1", "t", "t", hosts=[h], hosts_total=1, scan_type="connect")

    def test_text_json_csv_grep(self):
        p = PortEntry(22, "tcp", "open", service="ssh", product="openssh", version="8.2p1")
        f = Finding("CVE-1", "title", 9.0, "cve", port=22, adjusted=9.0)
        rep = self.make([p], [f])
        self.assertIn("22/tcp", report.render_text(rep))
        self.assertEqual(json.loads(report.render_json(rep))["hosts"][0]["findings"][0]["severity"], "critical")
        self.assertIn("CVE-1", report.render_csv(rep))
        self.assertIn("22/open/tcp//ssh//OpenSSH 8.2p1/", report.render_grep(rep))

    def test_diff(self):
        p = PortEntry(22, "tcp", "open", service="ssh", product="openssh", version="8.2p1")
        old = self.make([p], []).to_dict()
        new_port = PortEntry(6379, "tcp", "open", service="redis", product="redis", version="5.0.7")
        new_find = Finding("redis-no-auth", "Redis open", 9.8, "misconfig", port=6379, adjusted=9.8)
        new = self.make([p, new_port], [new_find]).to_dict()
        text, changed = report.diff_reports(old, new)
        self.assertTrue(changed)
        self.assertIn("port 6379/tcp opened", text)
        self.assertIn("redis-no-auth", text)
        self.assertEqual(report.diff_reports(old, old), ("No differences.\n", False))


if __name__ == "__main__":
    unittest.main()
