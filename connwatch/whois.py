"""Who an address belongs to, from the five registries that hand addresses out."""

import ipaddress
import re
import socket
import time
from dataclasses import dataclass

IANA = "whois.iana.org"
# A reply can name any server at all as the next one to ask. Only these are followed.
REGISTRIES = {"whois.arin.net", "whois.ripe.net", "whois.apnic.net", "whois.lacnic.net", "whois.afrinic.net"}
PORT = 43
MONTH = 30 * 24 * 3600


class NoAnswer(Exception):
    pass


@dataclass(frozen=True)
class Owner:
    first: str
    last: str
    name: str
    organisation: str
    country: str

    def __str__(self):
        label = self.organisation or self.name or "owner not given"
        return f"{label} ({self.country})" if self.country else label


def ask(server, question, timeout=8, port=None):
    try:
        with socket.create_connection((server, port or PORT), timeout) as s:
            s.sendall(question.encode() + b"\r\n")
            parts = []
            while len(parts) < 100 and (part := s.recv(65536)):
                parts.append(part)
    except OSError as e:
        raise NoAnswer(f"{server} did not answer: {e}") from e
    return b"".join(parts).decode("utf-8", "replace")


def fields(text):
    """Every 'name: value' line, as pairs in order. Names are in lower case."""
    pairs = re.findall(r"^([A-Za-z][\w-]*):[ \t]*(\S.*?)\s*$", text, re.MULTILINE)
    return [(name.lower(), value) for name, value in pairs]


def pick(pairs, *names):
    """The first value of the first of these names that is there."""
    for name in names:
        for found, value in pairs:
            if found == name:
                return value
    return ""


def next_server(pairs):
    named = pick(pairs, "refer", "referralserver", "whois").lower()
    host = re.sub(r"^r?whois://", "", named).split(":")[0].strip("/")
    return host if host in REGISTRIES else None


def parse(text):
    """The most exact network in a reply, or None. Replies often list a block and the smaller ones inside it."""
    best = None
    for part in re.split(r"\n\s*\n(?=(?:inet6?num|NetRange):)", text):
        pairs = fields(part)
        span = pick(pairs, "netrange", "inetnum", "inet6num")
        if not span:
            continue
        try:
            first, last = bounds(span)
        except ValueError:
            continue
        size = int(last) - int(first)
        organisation = pick(pairs, "organization", "orgname", "org-name", "owner", "descr")
        owner = Owner(
            str(first), str(last), pick(pairs, "netname"), re.sub(r"\s*\([A-Z0-9-]+\)$", "", organisation), pick(pairs, "country").upper()
        )
        if best is None or size < best[0]:
            best = size, owner
    return best[1] if best else None


def bounds(span):
    if " - " in span:
        first, last = (ipaddress.ip_address(end.strip()) for end in span.split(" - "))
        return first, last
    network = ipaddress.ip_network(
        re.sub(r"^(\d+(?:\.\d+){0,2})/", lambda m: m[1] + ".0" * (3 - m[1].count(".")) + "/", span.strip()), strict=False
    )
    return network[0], network[-1]


def look_up(address, ask=ask):
    """Asks IANA which registry looks after an address, then that registry, following it once or twice if it points on."""
    server, owner = IANA, None
    for _ in range(4):
        reply = ask(server, f"n + {address}" if server == "whois.arin.net" else address)
        if server != IANA:
            owner = parse(reply) or owner
        following = next_server(fields(reply))
        if not following or following == server:
            break
        server = following
    if owner is None:
        raise NoAnswer(f"No registry said who has {address}.")
    return owner


class Owners:
    """Remembers answers by network for a month. The registries limit how often you may ask."""

    def __init__(self, history, look_up=look_up, clock=time.time):
        self.db = history.db
        self.look_up = look_up
        self.clock = clock

    def of(self, address):
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            return None
        rows = self.db.execute(
            "SELECT first, last, name, organisation, country FROM owner WHERE version = ? AND looked_up > ?",
            (ip.version, self.clock() - MONTH),
        )
        known = [Owner(*row) for row in rows]
        inside = [o for o in known if ipaddress.ip_address(o.first) <= ip <= ipaddress.ip_address(o.last)]
        if inside:
            return min(inside, key=lambda o: int(ipaddress.ip_address(o.last)) - int(ipaddress.ip_address(o.first)))
        owner = self.look_up(address)
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO owner VALUES (?, ?, ?, ?, ?, ?, ?)",
                (owner.first, owner.last, ip.version, owner.name, owner.organisation, owner.country, self.clock()),
            )
        return owner
