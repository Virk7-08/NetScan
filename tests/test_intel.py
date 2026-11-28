"""--traceroute, -sC service details, pretty names, unrated risk."""
import asyncio
import http.server
import json
import logging
import os
import sys
import threading
import unittest

from netscan import cli, details, intel, report
from netscan.cvedb import CveDb
from netscan.engine import ScanOptions, Scanner
from netscan.fingerprint import _server_extra
from netscan.models import HostResult, PortEntry
from netscan.targets import Target
from tests.fake_services import PORTS, start_all

logging.getLogger("asyncio").setLevel(logging.CRITICAL)

LINUX_TRACE = """traceroute to 13.205.42.106 (13.205.42.106), 20 hops max, 60 byte packets
 1  192.168.1.1  0.612 ms
 2  * 
 3  * 
 4  10.20.30.1  8.2 ms
 5  13.205.42.106  12.5 ms
"""
WIN_TRACE = """
Tracing route to 13.205.42.106 over a maximum of 20 hops

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     *        *        *     Request timed out.
  3     9 ms     8 ms    10 ms  10.20.30.1
  4    13 ms    12 ms    12 ms  13.205.42.106

Trace complete.
"""


class TracerouteParseTests(unittest.TestCase):
    def test_linux_output(self):
        hops = intel.parse_traceroute(LINUX_TRACE)
        self.assertEqual([h["ip"] for h in hops], ["192.168.1.1", None, None, "10.20.30.1", "13.205.42.106"])
        self.assertEqual(hops[0]["rtt_ms"], 0.61)
        self.assertIsNone(hops[1]["rtt_ms"])

    def test_windows_output(self):
        hops = intel.parse_traceroute(WIN_TRACE)
        self.assertEqual([h["ip"] for h in hops], ["192.168.1.1", None, "10.20.30.1", "13.205.42.106"])
        self.assertEqual(hops[0]["rtt_ms"], 0.5)          # "<1 ms"
        self.assertEqual(hops[2]["rtt_ms"], 8.0)

    def test_compress_silent_hops(self):
        out = intel.compress_hops(intel.parse_traceroute(LINUX_TRACE))
        self.assertEqual(len(out), 4)
        self.assertEqual(out[1], {"silent": 2, "first": 2, "last": 3})

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "geteuid") and os.geteuid() == 0, "needs Linux root")
    def test_native_traceroute_on_loopback(self):
        hops = intel._native_traceroute("127.0.0.1", 5, 1.0)
        self.assertTrue(hops and hops[-1]["ip"] == "127.0.0.1")


class HelperTests(unittest.TestCase):
    def test_tech_robots_redirect_helpers(self):
        http_ = {"headers": {"x-powered-by": "PHP/8.1", "server": "cloudflare"}, "cookies": ["PHPSESSID=1"],
                 "body_sample": "<script src='/wp-content/a.js'>"}
        tech = details.detect_tech(http_)
        for t in ("WordPress", "PHP", "Cloudflare"):
            self.assertIn(t, tech)
        self.assertEqual(details.robots_entries("User-agent: *\nDisallow: /a\nDisallow: /\nAllow: /b\n"), ["/a", "/b"])
        self.assertEqual(details.redirect_target("/x?y=1", "http", "1.2.3.4", None)[:2], ("/x?y=1", "1.2.3.4"))
        self.assertIsNotNone(details.redirect_target("http://1.2.3.4:81/z", "http", "1.2.3.4", None))
        self.assertIsNone(details.redirect_target("https://1.2.3.4/z", "http", "1.2.3.4", None))   # scheme change
        self.assertIsNone(details.redirect_target("http://other.org/", "http", "1.2.3.4", None))
        self.assertEqual(details.parse_ehlo("250-host\r\n250-SIZE 1\r\n250 STARTTLS\r\n"), ["SIZE 1", "STARTTLS"])

    def test_pretty_labels_and_server_extra(self):
        self.assertEqual(PortEntry(80, "tcp", "open", product="apache", version="2.4.49", extra="Unix").label,
                         "Apache httpd 2.4.49 (Unix)")
        self.assertEqual(PortEntry(22, "tcp", "open", product="openssh", version="8.9p1").label, "OpenSSH 8.9p1")
        self.assertEqual(_server_extra("Apache/2.4.49 (Unix)"), "Unix")
        self.assertIsNone(_server_extra("nginx/1.18.0"))


class DetailsScanTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.servers, self.tmp = await start_all()

    async def asyncTearDown(self):
        for s in self.servers:
            s.close()
            await s.wait_closed()
        self.tmp.cleanup()

    async def scan(self, ports, **flags):
        opts = ScanOptions(tcp_ports=ports, scan_type="connect", skip_discovery=True, rdns=False,
                           timeout=1.0, retries=0, **flags)
        return (await Scanner(opts, CveDb.load()).run([Target("127.0.0.1")])).hosts[0]

    async def test_web_details(self):
        host = await self.scan([PORTS["http"]], checks=True)
        d = host.ports[0].details
        self.assertEqual(d["methods"], ["GET", "HEAD", "OPTIONS", "TRACE"])
        self.assertEqual(d["robots"], ["/admin", "/backup"])
        self.assertIn("PHP", d["tech"])
        self.assertTrue(any(f.id == "http-risky-methods" for f in host.findings))
        text = report.render_text(Scanner(ScanOptions(checks=True)) and
                                  type("R", (), {"version": "1", "started": "t", "scan_type": "connect", "hosts": [host],
                                                 "hosts_total": 1, "finished": "t", "features": {"checks": True}})())
        self.assertIn("Methods: GET, HEAD, OPTIONS, TRACE", text)
        self.assertIn("robots.txt: /admin, /backup", text)

    async def test_redirect_followed_and_not_followed(self):
        info = await details.http_probe("127.0.0.1", PORTS["http"], 1.0, False, None, "/go")
        d, _ = await details.web_details("127.0.0.1", PORTS["http"], info.http, False, None, 1.0)
        self.assertEqual(d["title"], "Welcome home")
        self.assertIn("WordPress", d["tech"])
        self.assertTrue(d["redirects"][0].startswith("302 -> /welcome"))
        info = await details.http_probe("127.0.0.1", PORTS["http"], 1.0, False, None, "/away")
        d, _ = await details.web_details("127.0.0.1", PORTS["http"], info.http, False, None, 1.0)
        self.assertIn("not followed", d["redirects"][0])

    async def test_tls_details(self):
        if not any(s for s in self.servers if PORTS["tls"] in [sk.getsockname()[1] for sk in s.sockets]):
            self.skipTest("no openssl to make a test certificate")
        host = await self.scan([PORTS["tls"]], checks=True)
        d = host.ports[0].details
        self.assertTrue(set(d["tls_versions"]) & {"TLSv1.2", "TLSv1.3"})
        out = report.render_host(host, features={"checks": True, "service": True})
        self.assertIn("Certificate:", out)
        self.assertIn("TLS versions:", out)

    async def test_smtp_details(self):
        host = await self.scan([PORTS["smtp"]], checks=True)
        self.assertIn("VRFY", host.ports[0].details["smtp_capabilities"])
        ids = {f.id for f in host.findings}
        self.assertTrue({"smtp-no-starttls", "smtp-user-enum"} <= ids)
        self.assertEqual(host.ports[0].label, "Postfix smtpd")

    async def test_details_absent_without_sC(self):
        host = await self.scan([PORTS["http"]], service_detect=True)
        self.assertEqual(host.ports[0].details, {})
        self.assertNotIn("details", report.render_host(host, features={"service": True}))

    async def test_unrated_when_nothing_could_be_assessed(self):
        async def handler(r, w):
            await r.read(1024)
            w.write(b"HTTP/1.1 200 OK\r\nServer: Apache\r\nContent-Type: text/html\r\nConnection: close\r\n\r\nhi")
            await w.drain()
            w.close()
        srv = await asyncio.start_server(handler, "127.0.0.1", 20881)
        try:
            opts = ScanOptions(tcp_ports=[20881], scan_type="connect", skip_discovery=True, rdns=False, cve=True,
                               risk=True, timeout=1.0, retries=0)
            rep = await Scanner(opts, CveDb.load()).run([Target("127.0.0.1")])
        finally:
            srv.close()
            await srv.wait_closed()
        h = rep.hosts[0]
        self.assertEqual(h.risk_rating, "unrated")
        text = report.render_text(rep)
        self.assertIn("NOT RATED", text)
        self.assertNotIn("0/100", text)
        self.assertIsNone(rep.to_dict()["hosts"][0]["risk_score"])

    async def test_traceroute_gating(self):
        host = await self.scan([PORTS["http"]], service_detect=True)
        self.assertIsNone(host.route)
        self.assertNotIn("Route to target", report.render_host(host, features={}))

    async def test_traceroute_flag_runs(self):
        host = await self.scan([PORTS["http"]], traceroute=True, max_hops=3)
        self.assertIsNotNone(host.route)
        text = report.render_host(host, features={"route": True})
        if host.route["hops"]:
            self.assertIn("Route to target", text)
        else:
            self.assertTrue(any("Traceroute failed" in n for n in host.notes))


class CliIntelTests(unittest.TestCase):
    def test_flags_resolve(self):
        from tests.test_flags import args
        feats, _ = cli.resolve_features(args(traceroute=True))
        self.assertTrue(feats["route"] and not feats["service"])
        feats, _ = cli.resolve_features(args(aggressive=True))
        self.assertTrue(feats["route"])


if __name__ == "__main__":
    unittest.main()


class InferenceTests(unittest.IsolatedAsyncioTestCase):
    def test_page_and_ssh_helpers(self):
        from netscan import inference
        self.assertEqual(inference.version_from_page("<address>Apache/2.4.41 (Ubuntu) Server at x</address>"),
                         ("apache", "2.4.41"))
        self.assertEqual(inference.version_from_page("<center>nginx/1.18.0</center>"), ("nginx", "1.18.0"))
        self.assertIsNone(inference.version_from_page("<center>nginx</center>"))
        self.assertEqual(inference.estimate_openssh({"kex": ["curve25519-sha256", "kex-strict-s-v00@openssh.com"]}), "9.6")
        self.assertIsNone(inference.estimate_openssh({"kex": ["diffie-hellman-group1-sha1"]}))

    async def test_version_hidden_in_header_but_printed_on_error_page(self):
        async def handler(r, w):
            req = (await r.read(1024)).decode("latin-1")
            if req.startswith("GET / "):
                body = "<html>hi</html>"
            else:
                body = "<address>Apache/2.4.41 (Ubuntu) Server at x Port 80</address>"
            w.write(f"HTTP/1.1 200 OK\r\nServer: Apache\r\nContent-Type: text/html\r\nContent-Length: {len(body)}"
                    f"\r\nConnection: close\r\n\r\n{body}".encode())
            await w.drain()
            w.close()
        srv = await asyncio.start_server(handler, "127.0.0.1", 20882)
        try:
            opts = ScanOptions(tcp_ports=[20882], scan_type="connect", skip_discovery=True, rdns=False,
                               service_detect=True, timeout=1.0, retries=0)
            host = (await Scanner(opts).run([Target("127.0.0.1")])).hosts[0]
        finally:
            srv.close()
            await srv.wait_closed()
        p = host.ports[0]
        self.assertEqual((p.product, p.version), ("apache", "2.4.41"))
        self.assertEqual(p.label.split(" (")[0], "Apache httpd 2.4.41")

    def test_banner_logo(self):
        from netscan.banner import logo
        self.assertIn("Virk7-08", logo())
        self.assertIn("\033[", logo(True))
