"""What has been seen before, and what you said is normal. Kept in one SQLite file."""

import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from connwatch.connection import neighbourhood

SCHEMA = """
CREATE TABLE IF NOT EXISTS seen (
  id INTEGER PRIMARY KEY,
  protocol TEXT NOT NULL, local TEXT NOT NULL, local_port INTEGER NOT NULL,
  remote TEXT NOT NULL, remote_port INTEGER NOT NULL,
  program TEXT NOT NULL,
  first REAL NOT NULL, last REAL NOT NULL,
  open INTEGER NOT NULL DEFAULT 1
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS one_open ON seen (protocol, local, local_port, remote, remote_port) WHERE open = 1;
CREATE INDEX IF NOT EXISTS by_remote ON seen (program, remote, remote_port, first);
CREATE TABLE IF NOT EXISTS normal_port (protocol TEXT, port INTEGER, program TEXT, PRIMARY KEY (protocol, port, program)) STRICT;
CREATE TABLE IF NOT EXISTS normal_remote (program TEXT, network TEXT, PRIMARY KEY (program, network)) STRICT;
CREATE TABLE IF NOT EXISTS owner (
  first TEXT NOT NULL, last TEXT NOT NULL, version INTEGER NOT NULL,
  name TEXT NOT NULL, organisation TEXT NOT NULL, country TEXT NOT NULL, looked_up REAL NOT NULL,
  PRIMARY KEY (version, first, last)
) STRICT;
"""


def default_path():
    base = os.environ.get("LOCALAPPDATA") if sys.platform == "win32" else os.environ.get("XDG_STATE_HOME")
    return Path(base or Path.home() / ".local" / "state") / "conn-watch" / "history.sqlite3"


class History:
    def __init__(self, path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=10)
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def record(self, connections, now):
        """Notes who is connected. A connection that was open last time and has gone is closed, and keeps its times."""
        current = {c.key: c for c in connections if c.remote and c.state == "ESTABLISHED"}
        with self.db:
            before = {
                tuple(row[1:]): row[0]
                for row in self.db.execute("SELECT id, protocol, local, local_port, remote, remote_port FROM seen WHERE open = 1")
            }
            self.db.executemany("UPDATE seen SET open = 0 WHERE id = ?", [(before[key],) for key in before.keys() - current.keys()])
            self.db.executemany("UPDATE seen SET last = ? WHERE id = ?", [(now, before[key]) for key in before.keys() & current.keys()])
            self.db.executemany(
                "INSERT INTO seen (protocol, local, local_port, remote, remote_port, program, first, last) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [(*key, current[key].program, now, now) for key in current.keys() - before.keys()],
            )

    def forget_before(self, then):
        with self.db:
            self.db.execute("DELETE FROM seen WHERE last < ? AND open = 0", (then,))

    def open_since(self, connection):
        row = self.db.execute(
            "SELECT first FROM seen WHERE open = 1 AND protocol = ? AND local = ? AND local_port = ? AND remote = ? AND remote_port = ?",
            connection.key,
        ).fetchone()
        return row[0] if row else None

    def starts(self, connection, after):
        """When this program opened a connection to this same place."""
        rows = self.db.execute(
            "SELECT first FROM seen WHERE program = ? AND remote = ? AND remote_port = ? AND first >= ? ORDER BY first",
            (connection.program, connection.remote, connection.remote_port, after),
        )
        return [first for (first,) in rows]

    def learn(self, connections):
        """Takes everything in the list as normal from now on. Returns how much of it was new."""
        with self.db:
            before = self.db.total_changes
            self.db.executemany(
                "INSERT OR IGNORE INTO normal_port VALUES (?, ?, ?)",
                [(c.protocol, c.local_port, c.program) for c in connections if c.listening],
            )
            self.db.executemany(
                "INSERT OR IGNORE INTO normal_remote VALUES (?, ?)",
                [(c.program, neighbourhood(c.remote)) for c in connections if c.external],
            )
            return self.db.total_changes - before

    def has_learned(self):
        return bool(self.db.execute("SELECT EXISTS (SELECT 1 FROM normal_port) OR EXISTS (SELECT 1 FROM normal_remote)").fetchone()[0])

    def is_normal(self, connection):
        if connection.listening:
            query = "SELECT 1 FROM normal_port WHERE protocol = ? AND port = ? AND program = ?"
            values = connection.protocol, connection.local_port, connection.program
        else:
            query = "SELECT 1 FROM normal_remote WHERE program = ? AND network = ?"
            values = connection.program, neighbourhood(connection.remote)
        with closing(self.db.execute(query, values)) as rows:
            return rows.fetchone() is not None
