"""One row of what netstat would show, whichever system it came from."""

import ipaddress
from dataclasses import dataclass

STATES = {
    "LISTEN": "waiting for someone to connect",
    "SYN_SENT": "asked to connect, no answer yet",
    "SYN_RECV": "someone asked to connect, not finished yet",
    "ESTABLISHED": "open, data can flow both ways",
    "FIN_WAIT1": "we are hanging up",
    "FIN_WAIT2": "we hung up, waiting for them",
    "TIME_WAIT": "closed, kept for a moment in case a late packet arrives",
    "CLOSE_WAIT": "they hung up and the program here has not",
    "LAST_ACK": "they hung up, then we did",
    "CLOSING": "both sides hung up at once",
    "CLOSED": "closed",
    "OPEN": "a UDP port, which has no states",
}

# Set aside for examples, so nobody has them. They count as the internet here, and the sample file can use them.
EXAMPLES = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


@dataclass(frozen=True)
class Connection:
    protocol: str  # tcp or udp
    local: str
    local_port: int
    remote: str  # empty when there is no other side
    remote_port: int
    state: str
    pid: int | None = None
    program: str = ""  # empty when the system would not say

    @property
    def key(self):
        """What makes this the same connection the next time we look."""
        return self.protocol, self.local, self.local_port, self.remote, self.remote_port

    @property
    def listening(self):
        return self.state in ("LISTEN", "OPEN") and not self.remote

    @property
    def external(self):
        """The other side is out on the internet, not on this computer or this network."""
        if not self.remote:
            return False
        ip = ipaddress.ip_address(self.remote)
        return ip.is_global or any(ip in n for n in EXAMPLES)

    @property
    def reachable(self):
        """Other computers can reach this listening port, as far as the address goes. A firewall may still stop them."""
        return self.listening and not ipaddress.ip_address(self.local).is_loopback

    @property
    def who(self):
        return self.program or "(unknown program)"


def tidy(address):
    """Drops a zone such as fe80::1%eth0, and shows an IPv4 address that is wrapped in IPv6 as IPv4."""
    ip = ipaddress.ip_address(address.split("%")[0])
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def neighbourhood(address):
    """The /24 or /48 around an address. Big services move between addresses, mostly inside one of these."""
    ip = ipaddress.ip_address(address)
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False))
