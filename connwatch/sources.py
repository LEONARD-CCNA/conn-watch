"""Reads the open connections: from /proc on Linux, and from netstat on Windows."""

import csv
import io
import ipaddress
import re
import struct
import subprocess
import sys
from pathlib import Path

from connwatch.connection import Connection, tidy

LINUX_STATES = [
    "",
    "ESTABLISHED",
    "SYN_SENT",
    "SYN_RECV",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "TIME_WAIT",
    "CLOSED",
    "CLOSE_WAIT",
    "LAST_ACK",
    "LISTEN",
    "CLOSING",
    "SYN_RECV",
]
WINDOWS_STATES = {"LISTENING": "LISTEN", "SYN_RECEIVED": "SYN_RECV", "FIN_WAIT_1": "FIN_WAIT1", "FIN_WAIT_2": "FIN_WAIT2"}


class CannotRead(Exception):
    pass


def snapshot():
    if sys.platform == "linux":
        return read_proc()
    if sys.platform == "win32":
        return read_netstat(run("netstat", "-ano"), read_tasklist(run("tasklist", "/fo", "csv", "/nh")))
    raise CannotRead("conn-watch reads connections on Linux and Windows only.")


def run(*command):
    try:
        return subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=60, check=True).stdout
    except (OSError, subprocess.SubprocessError) as e:
        raise CannotRead(f"{command[0]} did not work: {e}") from e


def read_proc(proc=Path("/proc")):
    owners = socket_owners(proc)
    found = []
    for protocol in ("tcp", "udp"):
        for name in (protocol, protocol + "6"):
            try:
                rows = (proc / "net" / name).read_text().splitlines()[1:]
            except OSError:
                continue  # IPv6 can be switched off
            for row in rows:
                cells = row.split()
                local, local_port = proc_address(cells[1])
                remote, remote_port = proc_address(cells[2])
                pid, program = owners.get(cells[9], (None, ""))
                state = LINUX_STATES[int(cells[3], 16)] if protocol == "tcp" else "OPEN" if not remote_port else "ESTABLISHED"
                found.append(Connection(protocol, local, local_port, remote if remote_port else "", remote_port, state, pid, program))
    return found


def proc_address(text):
    """Reads 0100007F:1F90. The address is in 32-bit words, each stored back to front."""
    address, port = text.split(":")
    words = bytes.fromhex(address)
    straight = b"".join(struct.pack(">I", word) for (word,) in struct.iter_unpack("<I", words))
    return tidy(str(ipaddress.ip_address(straight))), int(port, 16)


def socket_owners(proc):
    """Which program holds each socket, by inode. Without root, only your own programs can be looked at."""
    owners = {}
    for link in proc.glob("[0-9]*/fd/*"):
        try:
            target = str(link.readlink())
            if target.startswith("socket:["):
                process = link.parent.parent
                owners[target[8:-1]] = int(process.name), (process / "comm").read_text().strip()
        except OSError:
            continue  # it belongs to someone else, or was closed as we looked
    return owners


def read_netstat(text, programs):
    """Reads the output of netstat -ano on Windows."""
    found = []
    for line in text.splitlines():
        cells = line.split()
        if len(cells) not in (4, 5) or cells[0] not in ("TCP", "UDP") or not cells[-1].isdigit():
            continue
        local, local_port = netstat_address(cells[1])
        remote, remote_port = netstat_address(cells[2])
        if len(cells) == 4:
            state = "OPEN"
        elif remote_port == 0:
            state = "LISTEN"  # netstat translates the word itself on a Windows that is not in English
        else:
            state = WINDOWS_STATES.get(cells[3], cells[3])
        pid = int(cells[-1])
        found.append(
            Connection(
                cells[0].lower(),
                local,
                local_port,
                remote if remote_port else "",
                remote_port,
                state,
                pid or None,
                programs.get(pid, "") if pid else "",
            )
        )
    return found


def netstat_address(text):
    if text == "*:*":
        return "", 0
    address, port = re.fullmatch(r"\[?([^\]]+)\]?:(\d+)", text).groups()
    return tidy(address), int(port)


def read_tasklist(text):
    return {int(row[1]): row[0] for row in csv.reader(io.StringIO(text)) if len(row) > 1 and row[1].isdigit()}
