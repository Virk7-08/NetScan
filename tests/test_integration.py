"""End-to-end scans against the fake services (connect scan, no privileges needed)."""
import logging
import unittest

from netscan.cvedb import CveDb
from netscan.engine import ScanOptions, Scanner
from netscan.targets import Target
from tests.fake_services import PORTS, start_all


logging.getLogger("asyncio").setLevel(logging.CRITICAL)   # fake TLS server logs expected handshake failures
CLOSED = [20001, 20002, 20003]


class IntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.servers, self.tmp = await start_all()
        opts = ScanOptions(tcp_ports=sorted(PORTS.values()) + CLOSED, scan_type="connect", skip_discovery=True,
                           rdns=False, service_detect=True, cve=True, checks=True, os_detect=True,
                           risk=True, timeout=1.0, retries=0)
        report = await Scanner(opts, CveDb.load()).run([Target("127.0.0.1")])
        self.host = report.hosts[0]
        self.report = report
        self.by_port = {p.port: p for p in self.host.ports}
        self.ids = {(f.id, f.port) for f in self.host.findings}

    async def asyncTearDown(self):
        for s in self.servers:
            s.close()
            await s.wait_closed()
        self.tmp.cleanup()

    async def test_services_identified(self):
        expect = {"ftp": ("ftp", "vsftpd", "2.3.4"), "ssh": ("ssh", "openssh", "8.2p1"),
                  "http": ("http", "apache", "2.4.49"), "redis": ("redis", "redis", "5.0.7"),
                  "mysql": ("mysql", "mysql", "5.7.12"), "memcached": ("memcached", "memcached", "1.4.25"),
                  "elastic": ("elasticsearch", "elasticsearch", "1.4.2"), "docker": ("docker", "docker", "20.10.7"),
                  "vnc": ("vnc", "vnc", "3.8"), "telnet": ("telnet", None, None)}
        for key, want in expect.items():
            with self.subTest(service=key):
                p = self.by_port[PORTS[key]]
                self.assertEqual(p.state, "open")
                self.assertEqual((p.service, p.product, p.version), want)

    async def test_tls_service(self):
        p = self.by_port.get(PORTS["tls"])
        if p is None:
            self.skipTest("openssl CLI unavailable, TLS fake not started")
        self.assertTrue(p.tls)
        self.assertEqual((p.product, p.version), ("nginx", "1.18.0"))
        self.assertEqual(p.tls_info["cert"]["subject"]["CN"], "fake.test")
        self.assertIn(("tls-self-signed", PORTS["tls"]), self.ids)

    async def test_cve_and_misconfig_findings(self):
        want = {("CVE-2011-2523", PORTS["ftp"]), ("CVE-2021-42013", PORTS["http"]), ("CVE-2015-1427", PORTS["elastic"]),
                ("CVE-2016-6662", PORTS["mysql"]), ("redis-no-auth", PORTS["redis"]),
                ("memcached-no-auth", PORTS["memcached"]), ("docker-no-auth", PORTS["docker"]),
                ("elasticsearch-no-auth", PORTS["elastic"]), ("vnc-no-auth", PORTS["vnc"]),
                ("ftp-anonymous", PORTS["ftp"]), ("exposed-telnet", PORTS["telnet"]),
                ("CVE-2023-48795", PORTS["ssh"]), ("web-git-exposed", PORTS["http"]),
                ("web-phpinfo", PORTS["http"]), ("web-dir-listing", PORTS["http"])}
        self.assertEqual(want - self.ids, set())

    async def test_version_ranges_respected(self):
        # fake OpenSSH 8.2p1: older than the regreSSHion range (8.5+) and newer than the 7.8 enumeration fix
        self.assertNotIn(("CVE-2024-6387", PORTS["ssh"]), self.ids)
        self.assertNotIn(("CVE-2018-15473", PORTS["ssh"]), self.ids)
        self.assertIn(("CVE-2023-38408", PORTS["ssh"]), self.ids)      # < 9.3p2

    async def test_risk_and_ordering(self):
        self.assertGreaterEqual(self.host.risk_score, 80)
        scores = [f.adjusted for f in self.host.findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(self.host.hidden_ports, {"closed": len(CLOSED)})

    async def test_json_roundtrip(self):
        import json
        doc = json.loads(json.dumps(self.report.to_dict()))
        self.assertEqual(len(doc["hosts"][0]["ports"]), len(self.host.ports))


class ClosedHostTests(unittest.IsolatedAsyncioTestCase):
    async def test_all_closed_ports(self):
        opts = ScanOptions(tcp_ports=[1, 2, 3], scan_type="connect", skip_discovery=True, rdns=False, retries=0)
        report = await Scanner(opts, CveDb.load()).run([Target("127.0.0.1")])
        host = report.hosts[0]
        self.assertEqual((host.ports, host.findings, host.risk_score), ([], [], 0))
        self.assertEqual(host.hidden_ports, {"closed": 3})


if __name__ == "__main__":
    unittest.main()
