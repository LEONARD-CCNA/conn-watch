import tempfile
import unittest
from pathlib import Path

from connwatch import sources
from connwatch.connection import Connection, neighbourhood, tidy

SAMPLE = Path(__file__).parent.parent / "sample"


class ProcTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.proc = Path(folder.name)
        (self.proc / "net").mkdir()
        (self.proc / "42" / "fd").mkdir(parents=True)
        (self.proc / "42" / "comm").write_text("nginx\n")
        (self.proc / "42" / "fd" / "3").symlink_to("socket:[1001]")
        (self.proc / "42" / "fd" / "4").symlink_to("/dev/null")

    def write(self, name, *rows):
        (self.proc / "net" / name).write_text("\n".join(["  sl  local_address rem_address   st", *rows, ""]))

    @staticmethod
    def row(local, remote, state, inode):
        return f"   0: {local} {remote} {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 100 0 0 10 0"

    @unittest.skipIf(sources.sys.platform == "win32", "needs symbolic links")
    def test_reads_addresses_that_are_stored_back_to_front(self):
        self.write("tcp", self.row("0100007F:1F90", "00000000:0000", "0A", 1001), self.row("1701A8C0:C350", "0A7100CB:01BB", "01", 1002))
        self.write("tcp6", self.row("00000000000000000000000001000000:0016", "00000000000000000000000000000000:0000", "0A", 1003),
                   self.row("0000000000000000FFFF00001701A8C0:01BB", "0000000000000000FFFF00000A7100CB:D431", "08", 1001))  # fmt: skip
        self.write("udp", self.row("00000000:14E9", "00000000:0000", "07", 1004))
        self.assertEqual(
            [
                Connection("tcp", "127.0.0.1", 8080, "", 0, "LISTEN", 42, "nginx"),
                Connection("tcp", "192.168.1.23", 50000, "203.0.113.10", 443, "ESTABLISHED"),
                Connection("tcp", "::1", 22, "", 0, "LISTEN"),
                Connection("tcp", "192.168.1.23", 443, "203.0.113.10", 54321, "CLOSE_WAIT", 42, "nginx"),
                Connection("udp", "0.0.0.0", 5353, "", 0, "OPEN"),
            ],
            sources.read_proc(self.proc),
        )


class NetstatTest(unittest.TestCase):
    def test_reads_the_sample(self):
        programs = sources.read_tasklist((SAMPLE / "tasklist.csv").read_text())
        found = sources.read_netstat((SAMPLE / "netstat.txt").read_text(), programs)
        self.assertEqual(14, len(found))
        self.assertEqual(Connection("tcp", "0.0.0.0", 135, "", 0, "LISTEN", 1012, "svchost.exe"), found[0])
        self.assertEqual(Connection("tcp", "2001:db8::23", 50400, "2001:db8:9::5", 443, "ESTABLISHED", 7204, "chrome.exe"), found[11])
        self.assertEqual(Connection("udp", "fe80::1c2b", 1900, "", 0, "OPEN", 2216, "svchost.exe"), found[13])

    def test_the_word_for_listening_can_be_in_another_language(self):
        (found,) = sources.read_netstat("  TCP    0.0.0.0:80    0.0.0.0:0    ABHÖREN    4\n", {})
        self.assertEqual("LISTEN", found.state)


class ConnectionTest(unittest.TestCase):
    def test_what_is_outside(self):
        for address, outside in {"8.8.8.8": True, "203.0.113.9": True, "192.168.1.9": False, "10.1.1.1": False, "127.0.0.1": False, "169.254.1.1": False, "fe80::1": False, "2606:4700::1": True}.items():  # fmt: skip
            self.assertEqual(outside, Connection("tcp", "10.0.0.1", 1, address, 443, "ESTABLISHED").external, address)

    def test_tidies_addresses(self):
        self.assertEqual("fe80::1", tidy("fe80::1%eth0"))
        self.assertEqual("10.0.0.1", tidy("::ffff:10.0.0.1"))
        self.assertEqual("203.0.113.0/24", neighbourhood("203.0.113.77"))
        self.assertEqual("2001:db8:9::/48", neighbourhood("2001:db8:9:1::5"))


class ThisComputerTest(unittest.TestCase):
    def test_sees_a_port_that_this_test_opens(self):
        import os  # noqa: PLC0415
        import socket  # noqa: PLC0415

        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port)) as client:
                found = sources.snapshot()
                (listening,) = [c for c in found if c.local_port == port and c.state == "LISTEN"]
                self.assertEqual((os.getpid(), False), (listening.pid, listening.reachable))
                (ours,) = [c for c in found if c.local_port == client.getsockname()[1]]
                self.assertEqual(("ESTABLISHED", port), (ours.state, ours.remote_port))
