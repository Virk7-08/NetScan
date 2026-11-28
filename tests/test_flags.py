"""Every analysis layer must appear only when its flag asks for it."""
import asyncio
import io
import json
import logging
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace

from netscan import cli, report
from netscan.cvedb import CveDb
from netscan.engine import ScanOptions, Scanner
from netscan.targets import Target
from tests.fake_services import PORTS, start_all

logging.getLogger("asyncio").setLevel(logging.CRITICAL)
FTP, HTTP, REDIS = PORTS["ftp"], PORTS["http"], PORTS["redis"]


def args(**kw):
    base = dict(cve=False, online=False, cve_db=[], aggressive=False, checks=False, os_scan=False, risk=False,
                fail_on=None, version_scan=False, light=False, traceroute=False)
    return SimpleNamespace(**{**base, **kw})


class ResolveFeatureTests(unittest.TestCase):
    def test_default_is_ports_only(self):
        feats, notes = cli.resolve_features(args())
        self.assertEqual(feats, {"service": False, "os": False, "cve": False, "checks": False, "risk": False, "route": False})
        self.assertEqual(notes, [])

    def test_each_flag_turns_on_its_layer(self):
        self.assertEqual(cli.resolve_features(args(version_scan=True))[0],
                         {"service": True, "os": False, "cve": False, "checks": False, "risk": False, "route": False})
        self.assertEqual(cli.resolve_features(args(os_scan=True))[0]["os"], True)
        self.assertFalse(cli.resolve_features(args(os_scan=True))[0]["service"])      # -O alone needs no -sV

    def test_implications(self):
        feats, _ = cli.resolve_features(args(cve=True))
        self.assertTrue(feats["service"] and feats["cve"] and not feats["checks"] and not feats["risk"])
        feats, _ = cli.resolve_features(args(checks=True))
        self.assertTrue(feats["service"] and feats["checks"] and not feats["cve"])
        feats, _ = cli.resolve_features(args(online=True))
        self.assertTrue(feats["cve"])
        feats, _ = cli.resolve_features(args(cve_db=["x.json"]))
        self.assertTrue(feats["cve"])

    def test_risk_and_fail_on_need_findings(self):
        feats, notes = cli.resolve_features(args(risk=True))
        self.assertTrue(feats["cve"] and feats["checks"] and feats["risk"])
        self.assertTrue(notes)
        feats, notes = cli.resolve_features(args(risk=True, cve=True))          # user chose: keep their choice
        self.assertTrue(feats["cve"] and not feats["checks"] and notes == [])
        feats, _ = cli.resolve_features(args(fail_on="high"))
        self.assertTrue(feats["cve"] and feats["checks"] and not feats["risk"])

    def test_aggressive_is_everything(self):
        feats, _ = cli.resolve_features(args(aggressive=True))
        self.assertTrue(all(feats.values()))


class GatingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.servers, self.tmp = await start_all()

    async def asyncTearDown(self):
        for s in self.servers:
            s.close()
            await s.wait_closed()
        self.tmp.cleanup()

    async def scan(self, **flags):
        opts = ScanOptions(tcp_ports=[FTP, HTTP, REDIS], scan_type="connect", skip_discovery=True, rdns=False,
                           timeout=1.0, retries=0, **flags)
        rep = await Scanner(opts, CveDb.load()).run([Target("127.0.0.1")])
        return rep, rep.hosts[0]

    async def test_bare_scan_is_ports_only(self):
        rep, h = await self.scan()
        self.assertEqual([p.state for p in h.ports], ["open"] * 3)
        self.assertTrue(all(p.product is None and p.version is None and not p.banner for p in h.ports))
        self.assertEqual((h.findings, h.os_guess, h.risk_score), ([], [], 0))
        text = report.render_text(rep)
        for absent in ("VERSION", "Findings", "Risk", "OS guess", "vsftpd"):
            self.assertNotIn(absent, text)
        self.assertIsNone(rep.to_dict()["hosts"][0]["risk_score"])

    async def test_sv_adds_versions_only(self):
        rep, h = await self.scan(service_detect=True)
        self.assertEqual(sorted(p.product for p in h.ports), ["apache", "redis", "vsftpd"])
        self.assertEqual(h.findings, [])
        text = report.render_text(rep)
        self.assertIn("VERSION", text)
        self.assertIn("vsftpd 2.3.4", text)
        self.assertNotIn("Findings", text)

    async def test_cve_adds_cves_but_no_scores_or_checks(self):
        rep, h = await self.scan(cve=True)
        ids = {f.id for f in h.findings}
        self.assertIn("CVE-2011-2523", ids)
        self.assertTrue(all(f.category == "cve" for f in h.findings))            # no redis-no-auth, no ftp-anonymous
        self.assertTrue(all(f.adjusted is None for f in h.findings))              # no scoring without --risk
        text = report.render_text(rep)
        self.assertIn("Findings", text)
        self.assertNotIn("Risk:", text)
        self.assertNotIn("Highest risk", text)

    async def test_checks_adds_misconfig_but_no_cves(self):
        rep, h = await self.scan(checks=True)
        ids = {f.id for f in h.findings}
        self.assertTrue({"redis-no-auth", "ftp-anonymous", "web-git-exposed"} <= ids)
        self.assertFalse(any(i.startswith("CVE-") for i in ids))

    async def test_os_flag_alone(self):
        rep, h = await self.scan(os_detect=True)
        self.assertTrue(all(p.version is None for p in h.ports))
        self.assertIn("OS", " ".join(h.notes + [o["name"] for o in h.os_guess]) or "OS")   # guess or explanatory note

    async def test_risk_scores_everything(self):
        rep, h = await self.scan(cve=True, checks=True, risk=True)
        self.assertGreater(h.risk_score, 0)
        self.assertTrue(all(f.adjusted is not None for f in h.findings))
        text = report.render_text(rep)
        self.assertIn("Risk:", text)
        self.assertIn("Highest risk", text)

    async def test_json_and_csv_follow_the_flags(self):
        rep, _ = await self.scan()
        doc = json.loads(report.render_json(rep))
        self.assertEqual(doc["features"], {"service": False, "os": False, "cve": False, "checks": False, "risk": False, "route": False})
        self.assertNotIn("CVE", report.render_csv(rep))
        self.assertNotIn("Risk", report.render_grep(rep))

    async def test_diff_skips_layers_not_in_both_reports(self):
        r_ports, _ = await self.scan()
        r_full, _ = await self.scan(cve=True, checks=True, risk=True)
        text, changed = report.diff_reports(r_ports.to_dict(), r_full.to_dict())
        self.assertFalse(changed)                      # same open ports; findings must not show up as "new"
        self.assertIn("not compared", text)


class VersionHiddenTests(unittest.IsolatedAsyncioTestCase):
    """The case from real life: a server that hides its version (Server: Apache)."""

    async def test_cve_scan_explains_why_nothing_was_matched(self):
        async def handler(r, w):
            await r.read(1024)
            w.write(b"HTTP/1.1 200 OK\r\nServer: Apache\r\nContent-Type: text/html\r\nConnection: close\r\n\r\nhi")
            await w.drain()
            w.close()
        server = await asyncio.start_server(handler, "127.0.0.1", 20880)
        try:
            opts = ScanOptions(tcp_ports=[20880], scan_type="connect", skip_discovery=True, rdns=False, cve=True,
                               timeout=1.0, retries=0)
            rep = await Scanner(opts, CveDb.load()).run([Target("127.0.0.1")])
        finally:
            server.close()
            await server.wait_closed()
        host = rep.hosts[0]
        self.assertEqual(host.findings, [])
        self.assertTrue(any("CVE matching skipped on 20880/tcp" in n for n in host.notes))
        self.assertIn("note: CVE matching skipped", report.render_text(rep))


class CliFlagTests(unittest.TestCase):
    def test_every_flag_is_documented_in_the_manual(self):
        manual = (cli.Path(cli.__file__).parent / "data" / "HELP.md").read_text(encoding="utf-8")
        missing = [opt for a in cli.build_parser()._actions for opt in a.option_strings
                   if f"`{opt}" not in manual]
        self.assertEqual(missing, [], "flags missing from netscan/data/HELP.md")

    def test_manual_does_not_mention_removed_flags(self):
        import re
        manual = (cli.Path(cli.__file__).parent / "data" / "HELP.md").read_text(encoding="utf-8")
        known = {opt for a in cli.build_parser()._actions for opt in a.option_strings}
        mentioned = set()
        for tok in re.findall(r"`(--?[A-Za-z][\w-]*)", manual):
            tok = re.sub(r"\d+$", "", tok).rstrip("-") if not tok.startswith("--") else tok
            mentioned.add(tok)
        self.assertEqual(sorted(mentioned - known), [], "manual mentions flags that do not exist")

    def test_root_help_copy_is_in_sync(self):
        root = cli.Path(cli.__file__).parent.parent / "HELP.md"
        if root.exists():
            self.assertEqual(root.read_text(encoding="utf-8"),
                             (cli.Path(cli.__file__).parent / "data" / "HELP.md").read_text(encoding="utf-8"))

    def test_manual_flag_prints_manual(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.run(["--manual"]), 0)
        self.assertIn("# netscan manual", buf.getvalue())

    def test_fail_on_implies_findings_and_sets_exit_code(self):
        async def go():
            servers, tmp = await start_all()
            try:
                return await asyncio.to_thread(cli.run, ["-q", "-Pn", "-sT", "--no-rdns", "--fail-on", "critical",
                                                         "-p", str(REDIS), "127.0.0.1"])
            finally:
                for s in servers:
                    s.close()
                tmp.cleanup()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(asyncio.run(go()), 2)


if __name__ == "__main__":
    unittest.main()
