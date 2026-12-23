"""Says which connections are worth a look, and why. A reason is a question to ask, not proof of anything."""

import itertools
import statistics
from collections import Counter
from dataclasses import dataclass

HOUR = 3600

# Ports that ordinary programs seldom use to reach the internet, and what they are known for.
ODD_PORTS = {
    23: "Telnet, which sends passwords unprotected",
    445: "Windows file sharing, which should stay inside a network",
    1337: "often picked by remote control tools",
    3389: "Remote Desktop, open to the internet",
    4444: "the usual port of a Metasploit shell",
    5555: "Android debugging, open to the internet",
    6667: "IRC, once common for controlling infected computers",
    31337: "a port known from old remote control tools",
}


@dataclass(frozen=True)
class Reason:
    rule: str
    text: str


def duration(seconds):
    if seconds < 120:
        return f"{seconds:.0f} seconds"
    if seconds < 2 * HOUR:
        return f"{seconds / 60:.0f} minutes"
    return f"{seconds / HOUR:.0f} hours"


def regular(starts, looked_every=0):
    """
    The gap in seconds when connections start like clockwork, or None.

    People and most programs connect at uneven times. A program that calls home on a timer does not. We only see a
    connection when we look, so a start can be off by one look either way, and that much unevenness is allowed.
    """
    gaps = [b - a for a, b in itertools.pairwise(starts)]
    if len(gaps) < 5:
        return None
    middle = statistics.median(gaps)
    allowed = max(0.1 * middle, looked_every)
    if middle >= 10 and middle > 2 * looked_every and all(abs(gap - middle) <= allowed for gap in gaps):
        return middle
    return None


def judge(connections, history, now, looked_every=0):
    """The connections with a reason to look at them, in the order they came."""
    learned = history.has_learned()
    crowds = Counter((c.program, c.remote) for c in connections if c.external and c.state == "ESTABLISHED")
    knocking = Counter(c.program for c in connections if c.state == "SYN_SENT")
    half_open = Counter(c.local_port for c in connections if c.state == "SYN_RECV")
    found = []
    for c in connections:
        reasons = []
        if c.listening:
            if learned and not history.is_normal(c):
                where = "and other computers can reach it" if c.reachable else "on this computer only"
                reasons.append(Reason("new-port", f"port {c.local_port} was not open when you ran learn, {where}"))
        elif c.external and c.state in ("ESTABLISHED", "SYN_SENT", "CLOSE_WAIT"):
            if learned and not history.is_normal(c):
                reasons.append(Reason("new-remote", f"{c.who} has not talked to this part of the internet before"))
            if c.remote_port in ODD_PORTS:
                reasons.append(Reason("odd-port", f"port {c.remote_port} is {ODD_PORTS[c.remote_port]}"))
            since = history.open_since(c)
            if since is not None and now - since >= HOUR:
                reasons.append(Reason("long", f"open for {duration(now - since)} without a break"))
            gap = regular(history.starts(c, now - 24 * HOUR), looked_every)
            if gap:
                reasons.append(Reason("clockwork", f"{c.who} connects here every {duration(gap)}, like a timer"))
            if crowds[c.program, c.remote] >= 20:
                reasons.append(Reason("crowd", f"{c.who} has {crowds[c.program, c.remote]} connections to this one address"))
        if c.state == "SYN_SENT" and knocking[c.program] >= 20:
            reasons.append(Reason("knocking", f"{c.who} is waiting for {knocking[c.program]} answers at once, as a port scan would"))
        if c.state == "SYN_RECV" and half_open[c.local_port] >= 50:
            reasons.append(
                Reason("half-open", f"{half_open[c.local_port]} half-open connections to port {c.local_port}, as in a SYN flood")
            )
        if reasons:
            found.append((c, reasons))
    return found
