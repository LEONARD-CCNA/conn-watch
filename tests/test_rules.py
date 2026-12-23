import unittest

from connwatch.connection import Connection
from connwatch.history import History
from connwatch.rules import judge, regular

HOUR = 3600


def out(program="app", remote="203.0.113.10", port=443, local=50000, state="ESTABLISHED"):
    return Connection("tcp", "192.168.1.23", local, remote, port, state, 7, program)


def listen(port, program="app", address="0.0.0.0"):
    return Connection("tcp", address, port, "", 0, "LISTEN", 7, program)


class RulesTest(unittest.TestCase):
    def setUp(self):
        self.history = History(":memory:")
        self.addCleanup(self.history.close)

    def rules(self, connections, now=0, **more):
        return [(c.local_port, r.rule) for c, reasons in judge(connections, self.history, now, **more) for r in reasons]

    def test_nothing_is_new_before_anything_is_learned(self):
        self.assertEqual([], self.rules([listen(8080), out()]))

    def test_new_ports_and_places_stand_out(self):
        self.assertEqual(2, self.history.learn([listen(8080), out(), out(local=50001)]))
        same = [listen(8080), out(remote="203.0.113.99", local=51000)]  # the same neighbourhood
        self.assertEqual([], self.rules(same))
        self.assertEqual([(8081, "new-port"), (8080, "new-port"), (50000, "new-remote"), (50001, "new-remote")],
                         self.rules([listen(8081), listen(8080, "other"), out("other"), out(remote="198.51.100.1", local=50001)]))  # fmt: skip
        self.assertEqual([], self.rules([out(remote="192.168.1.7", port=445)]))

    def test_says_whether_others_can_reach_a_new_port(self):
        self.history.learn([listen(1)])
        texts = [r.text for _, reasons in judge([listen(2), listen(3, address="127.0.0.1")], self.history, 0) for r in reasons]
        self.assertEqual(
            [
                "port 2 was not open when you ran learn, and other computers can reach it",
                "port 3 was not open when you ran learn, on this computer only",
            ],
            texts,
        )

    def test_odd_ports_count_only_on_the_way_out(self):
        self.assertEqual([(50000, "odd-port")], self.rules([out(port=6667), out(remote="10.0.0.4", port=6667, local=50001), listen(6667)]))

    def test_a_connection_that_stays_open_for_an_hour(self):
        for minute in range(0, 61, 10):
            self.history.record([out()], minute * 60)
        self.assertEqual([], self.rules([out()], 59 * 60))
        self.assertEqual([(50000, "long")], self.rules([out()], HOUR))
        self.history.record([], HOUR + 1)
        self.history.record([out()], HOUR + 2)
        self.assertEqual([], self.rules([out()], HOUR + 3))

    def test_a_program_that_calls_home_on_a_timer(self):
        for i in range(6):
            self.history.record([out(local=50000 + i)], i * 300)
            self.history.record([], i * 300 + 5)
        self.history.record([out(local=50009)], 1800)
        ((_, (reason,)),) = judge([out(local=50009)], self.history, 1800)
        self.assertEqual("app connects here every 5 minutes, like a timer", reason.text)
        self.assertEqual([], self.rules([out("other", local=50009)], 1800))

    def test_what_counts_as_regular(self):
        self.assertEqual(60, regular([0, 60, 120, 181, 240, 300]))
        self.assertIsNone(regular([0, 60, 120, 180, 240]))  # too few to say
        self.assertIsNone(regular([0, 45, 130, 170, 260, 300]))
        self.assertIsNone(regular([0, 5, 10, 15, 20, 25]))  # one page load, not a timer
        starts = [0, 60, 125, 180, 240, 305]
        self.assertIsNotNone(regular(starts, looked_every=5))
        self.assertIsNone(regular(starts, looked_every=40))  # we don't look often enough to tell

    def test_many_at_once(self):
        crowd = [out(local=50000 + i) for i in range(20)]
        self.assertEqual({"crowd"}, {rule for _, rule in self.rules(crowd)})
        self.assertEqual([], self.rules(crowd[1:]))
        scan = [out(remote=f"10.0.0.{i}", local=40000 + i, state="SYN_SENT") for i in range(20)]
        self.assertEqual({"knocking"}, {rule for _, rule in self.rules(scan)})
        flood = [Connection("tcp", "10.0.0.1", 80, f"203.0.113.{i}", 1000, "SYN_RECV") for i in range(50)]
        self.assertEqual({"half-open"}, {rule for _, rule in self.rules(flood)})


class HistoryTest(unittest.TestCase):
    def test_old_rows_go_and_open_ones_stay(self):
        history = History(":memory:")
        self.addCleanup(history.close)
        history.record([out(), out(local=50001)], 0)
        history.record([out()], 10)
        history.forget_before(5)
        self.assertEqual([(50000, 0, 10)], history.db.execute("SELECT local_port, first, last FROM seen").fetchall())
