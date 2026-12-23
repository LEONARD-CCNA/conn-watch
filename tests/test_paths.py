import contextlib
import io
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from connwatch import cli, paths, report, trace, whois
from connwatch.connection import Connection
from connwatch.history import History
from connwatch.rules import Reason
from connwatch.trace import Hop

# Laid out like real replies. The names are made up.
ARIN = """
# ARIN WHOIS data and services

NetRange:       8.0.0.0 - 8.127.255.255
CIDR:           8.0.0.0/9
NetName:        BIG-BLOCK
Organization:   Big Block, Inc. (BIGB)

NetRange:       8.8.8.0 - 8.8.8.255
CIDR:           8.8.8.0/24
NetName:        EXAMPLE
Organization:   Example Search LLC (EXAM-1)

OrgName:        Example Search LLC
Country:        US
"""
AFRINIC = """
% This is the AfriNIC Whois server.

inetnum:        41.90.0.0 - 41.90.255.255
netname:        EXAMPLE-KE
descr:          Example Mobile Kenya
country:        KE
source:         AFRINIC
"""
LACNIC = """
inetnum:     200.160.0/20
owner:       Exemplo do Brasil
country:     br
"""


class WhoisTest(unittest.TestCase):
    def test_reads_each_registry(self):
        self.assertEqual(whois.Owner("8.8.8.0", "8.8.8.255", "EXAMPLE", "Example Search LLC", "US"), whois.parse(ARIN))
        self.assertEqual("Example Mobile Kenya (KE)", str(whois.parse(AFRINIC)))
        self.assertEqual(whois.Owner("200.160.0.0", "200.160.15.255", "", "Exemplo do Brasil", "BR"), whois.parse(LACNIC))
        self.assertIsNone(whois.parse("% No match found\n"))
        self.assertIsNone(whois.parse("inetnum: not an address\n"))

    def test_follows_the_registries_and_nobody_else(self):
        asked = []

        def ask(server, question):
            asked.append((server, question))
            return {
                "whois.iana.org": "refer: whois.arin.net\n",
                "whois.arin.net": ARIN + "\nReferralServer:  rwhois://evil.example:4321\n",
            }[server]

        self.assertEqual("Example Search LLC (US)", str(whois.look_up("8.8.8.8", ask)))
        self.assertEqual([("whois.iana.org", "8.8.8.8"), ("whois.arin.net", "n + 8.8.8.8")], asked)

    def test_goes_on_when_a_block_was_moved_to_another_registry(self):
        replies = {
            "whois.iana.org": "refer: whois.arin.net\n",
            "whois.arin.net": "NetRange: 41.0.0.0 - 41.255.255.255\nReferralServer: whois://whois.afrinic.net\n",
            "whois.afrinic.net": AFRINIC,
        }
        self.assertEqual("Example Mobile Kenya (KE)", str(whois.look_up("41.90.1.1", lambda server, _: replies[server])))
        with self.assertRaises(whois.NoAnswer):
            whois.look_up("41.90.1.1", lambda *_: "refer: whois.whois.example\n")

    def test_speaks_to_a_real_server(self):
        with socket.create_server(("127.0.0.1", 0)) as server:

            def serve():
                client, _ = server.accept()
                with client:
                    self.question = client.recv(100)
                    client.sendall(AFRINIC.encode())

            threading.Thread(target=serve, daemon=True).start()
            self.assertEqual(AFRINIC, whois.ask("127.0.0.1", "41.90.1.1", port=server.getsockname()[1]))
        self.assertEqual(b"41.90.1.1\r\n", self.question)

    def test_remembers_a_whole_network_for_a_month(self):
        history = History(":memory:")
        self.addCleanup(history.close)
        asked, now = [], [0]

        def look_up(address):
            asked.append(address)
            return whois.parse(ARIN)

        owners = whois.Owners(history, look_up, lambda: now[0])
        self.assertEqual(owners.of("8.8.8.8"), owners.of("8.8.8.99"))
        self.assertIsNone(owners.of("192.168.1.1"))
        now[0] = whois.MONTH + 1
        owners.of("8.8.8.8")
        self.assertEqual(["8.8.8.8", "8.8.8.8"], asked)


class TraceTest(unittest.TestCase):
    @staticmethod
    def answer(kind, code, address, origin=2):
        family = (
            struct.pack("=HH", 2, 0) + socket.inet_aton(address)
            if origin != 3
            else struct.pack("=HHI", 10, 0, 0) + socket.inet_pton(socket.AF_INET6, address)
        )
        return struct.pack("=IBBBBII", 113, origin, kind, code, 0, 0, 0) + family

    def test_reads_what_routers_say(self):
        hop = Hop(3)
        trace.note(hop, self.answer(11, 0, "10.0.0.1"), 5.0, "203.0.113.1")
        trace.note(hop, self.answer(11, 0, "10.0.0.2"), 4.0, "203.0.113.1")
        self.assertEqual((["10.0.0.1", "10.0.0.2"], 4.0, False, ""), (hop.addresses, hop.best, hop.arrived, hop.stopped))
        for data, target, arrived, stopped in [
            (self.answer(3, 3, "203.0.113.1"), "203.0.113.1", True, ""),
            (self.answer(3, 3, "10.0.0.9"), "203.0.113.1", False, "this router, not 203.0.113.1, turned the packet away"),
            (self.answer(3, 13, "10.0.0.9"), "203.0.113.1", False, "this router has no way on, or is not allowed to pass it on"),
        ]:
            hop = Hop(1)
            trace.note(hop, data, 1.0, target)
            self.assertEqual((arrived, stopped), (hop.arrived, hop.stopped))
        with self.assertRaises(trace.CannotTrace):
            trace.note(Hop(1), self.answer(0, 0, "10.0.0.1", origin=1)[:16], 1.0, "10.0.0.1")

    @unittest.skipIf(sys.platform == "win32", "Windows has no inet_pton for this in every Python")
    def test_reads_ipv6(self):
        hop = Hop(1)
        trace.note(hop, self.answer(3, 0, "2001:db8::1", origin=3), 1.0, "2001:db8::9")
        self.assertEqual((["2001:db8::1"], False), (hop.addresses, hop.arrived))
        trace.note(hop, self.answer(1, 4, "2001:db8::9", origin=3), 1.0, "2001:db8::9")
        self.assertTrue(hop.arrived)

    def test_traces_to_this_computer(self):
        (hop,) = trace.trace("127.0.0.1")
        self.assertEqual((1, ["127.0.0.1"], True, 3), (hop.ttl, hop.addresses, hop.arrived, len(hop.times)))


class PathTest(unittest.TestCase):
    def steps(self):
        hops = [
            Hop(1, ["192.168.1.1"], [1.0]),
            Hop(2),
            Hop(3, ["41.90.1.1"], [9.0]),
            Hop(4),
            Hop(5, ["41.90.2.1"], [12.0]),
            Hop(6, ["8.8.8.8"], [90.0], True),
            Hop(7),
        ]
        names = {"41.90.1.1": "Mobile (KE)", "41.90.2.1": "Mobile (KE)", "8.8.8.8": "Search (US)"}
        return paths.name_hops(hops, names.__getitem__)

    def test_joins_hops_with_one_owner(self):
        self.assertEqual(
            [
                ("a private network", "hop 1"),
                ("no answer", "hop 2"),
                ("Mobile (KE)", "hops 3 to 5"),
                ("Search (US)", "hop 6"),
                ("no answer", "hop 7"),
            ],
            [(s.owner, s.hops) for s in paths.stretches(self.steps())],
        )

    def test_the_page_shows_names_as_text(self):
        c = Connection("tcp", "10.0.0.1", 5, "203.0.113.1", 443, "ESTABLISHED", 1, "<img src=x>")
        html = report.page("today", [c], [(c, [Reason("x", "a & b")])], [("<b>", paths.stretches(self.steps()))])
        self.assertIn("&lt;img src=x&gt;", html)
        self.assertIn("a &amp; b", html)
        self.assertNotIn("<img", html)
        self.assertNotIn("<b>", html)
        self.assertIn("Mobile (KE)<span>hops 3 to 5</span>", html)


class CommandLineTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def run_it(self, *args):
        out, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errors):
            code = cli.main(["--history", str(self.folder / "h.sqlite3"), *map(str, args)])
        return code, out.getvalue() + errors.getvalue()

    def test_learning_and_looking(self):
        sample = Path(__file__).parent.parent / "sample"
        clean = self.folder / "clean.txt"
        clean.write_text("\n".join(line for line in (sample / "netstat.txt").read_text().splitlines() if " 6120" not in line))
        tasks = "--tasks", sample / "tasklist.csv"
        code, text = self.run_it("now", "--from", sample / "netstat.txt", *tasks)
        self.assertEqual(1, code)
        self.assertIn("1 of 14 connections worth a look.\nRun 'conn-watch learn'", text)
        self.assertEqual((0, "Learned 8 new things as normal.\n"), self.run_it("learn", "--from", clean, *tasks))
        self.assertEqual((0, "Nothing odd in 12 connections.\n"), self.run_it("now", "--from", clean, *tasks))
        code, text = self.run_it("now", "--from", sample / "netstat.txt", *tasks)
        self.assertIn("helper32.exe  tcp 0.0.0.0:4444  LISTEN\n    port 4444 was not open when you ran learn", text)
        self.assertIn("2 of 14", text)
        code, text = self.run_it("learn", "--program", "helper32.exe", "--from", sample / "netstat.txt", *tasks)
        self.assertEqual("Learned 2 new things as normal.\n", text)

    def test_this_computer(self):
        self.assertIn(self.run_it("now", "--all")[0], (0, 1))
        self.assertIn(self.run_it("watch", "--every", 1, "--times", 2)[0], (0, 1))
        code, text = self.run_it("trace", "127.0.0.1", "--no-whois")
        self.assertEqual(0, code, text)
        self.assertEqual(0, self.run_it("report", self.folder / "r.html", "--trace", "127.0.0.1")[0])
        self.assertIn("<h2>Path to 127.0.0.1</h2>", (self.folder / "r.html").read_text())

    def test_mistakes(self):
        self.assertEqual((2, "There is no address for no.such.name.invalid.\n"), self.run_it("trace", "no.such.name.invalid"))
        self.assertEqual(2, self.run_it("now", "--from", self.folder / "missing.txt")[0])
        self.assertEqual((0, "That is a private address, so no registry has it.\n"), self.run_it("whois", "10.0.0.1"))
