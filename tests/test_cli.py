import io
import unittest
from contextlib import redirect_stdout

from netscan import cli


class CliParsingTests(unittest.TestCase):
    def parse(self, *argv):
        return cli.build_parser().parse_args(cli._norm_argv(list(argv)))

    def test_nmap_style_flags(self):
        a = self.parse("-sV", "-O", "-sS", "-p-", "-T4", "-Pn", "10.0.0.5")
        self.assertTrue(a.version_scan and a.os_scan and a.no_ping)
        self.assertEqual((a.ports, a.timing, a.tech, a.targets), ("-", 4, ["S"], ["10.0.0.5"]))

    def test_combined_scan_types(self):
        self.assertEqual(self.parse("-sS", "-sU", "1.2.3.4").tech, ["S", "U"])

    def test_lookup_runs_without_targets(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.run(["--lookup", "vsftpd", "2.3.4"]), 0)
        self.assertIn("CVE-2011-2523", buf.getvalue())

    def test_sv_scan_finds_services_end_to_end(self):
        import asyncio
        from tests.fake_services import PORTS, start_all

        async def go():
            servers, tmp = await start_all()
            try:
                return await asyncio.to_thread(
                    cli.run, ["-sV", "-Pn", "-sT", "-q", "--no-rdns", "--no-color", "-p", str(PORTS["ftp"]), "127.0.0.1"])
            finally:
                for s in servers:
                    s.close()
                tmp.cleanup()
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = asyncio.run(go())
        self.assertEqual(code, 0)
        self.assertIn("vsftpd 2.3.4", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
