"""Puts names on the hops of a path, and joins the ones that belong to the same network."""

import ipaddress
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from connwatch import whois
from connwatch.trace import Hop

NO_ANSWER = "no answer"


@dataclass
class Step:
    hop: Hop
    owner: str


@dataclass
class Stretch:
    owner: str
    steps: list[Step] = field(default_factory=list)

    @property
    def hops(self):
        first, last = self.steps[0].hop.ttl, self.steps[-1].hop.ttl
        return f"hop {first}" if first == last else f"hops {first} to {last}"


def name_hops(hops, look_up=whois.look_up, owners=None):
    """Asks who owns each address. Addresses are asked about once each, and the ones already known are not asked about."""
    wanted = dict.fromkeys(hop.addresses[0] for hop in hops if hop.addresses)
    names = {}
    if owners is None:
        with ThreadPoolExecutor(4) as pool:
            names = dict(zip(wanted, pool.map(lambda a: name(a, look_up), wanted), strict=True))
    else:
        names = {address: name(address, owners.of) for address in wanted}
    return [Step(hop, names[hop.addresses[0]] if hop.addresses else NO_ANSWER) for hop in hops]


def name(address, look_up):
    ip = ipaddress.ip_address(address)
    if ip.is_loopback:
        return "this computer"
    if not ip.is_global:
        return "a private network"
    try:
        return str(look_up(address))
    except whois.NoAnswer:
        return "owner not found"


def stretches(steps):
    """Joins neighbours with one owner. A silent hop between two of the same owner is counted as theirs."""
    found = []
    for i, step in enumerate(steps):
        owner = step.owner
        if owner == NO_ANSWER and found:
            following = next((s.owner for s in steps[i:] if s.owner != NO_ANSWER), None)
            if following == found[-1].owner:
                owner = following
        if not found or found[-1].owner != owner:
            found.append(Stretch(owner))
        found[-1].steps.append(step)
    return found
