"""
Finds the routers between here and somewhere else.

Every packet carries a TTL, and each router takes one off it. The router that takes off the last one drops the packet and
sends back "time exceeded", which gives its address away. So we send packets with a TTL of 1, 2, 3 and so on until one arrives.
"""

import ctypes
import ipaddress
import select
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

PROBES = 3
AT_ONCE = 6  # hops. More is faster, but routers ignore probes that come too thick.
FIRST_PORT = 33434


class CannotTrace(Exception):
    pass


@dataclass
class Hop:
    ttl: int
    addresses: list[str] = field(default_factory=list)  # more than one when traffic is shared between routers
    times: list[float] = field(default_factory=list)  # milliseconds
    arrived: bool = False
    stopped: str = ""  # why a router refused to pass the packet on

    @property
    def best(self):
        return min(self.times, default=None)


def resolve(host):
    """The address to trace to. IPv4 first, because it works from more places."""
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)
    except OSError as e:
        raise CannotTrace(f"There is no address for {host}.") from e
    return sorted((info[4][0] for info in found), key=lambda a: ipaddress.ip_address(a).version)[0]


def trace(address, longest=30, timeout=2.0):
    """Yields a Hop for each TTL and stops at the one that arrives, or at one that can't be passed."""
    if sys.platform == "linux":
        probe = probe_linux
    elif sys.platform == "win32":
        probe = probe_windows
    else:
        raise CannotTrace("conn-watch traces paths on Linux and Windows only.")
    for start in range(1, longest + 1, AT_ONCE):
        for hop in probe(address, range(start, min(start + AT_ONCE, longest + 1)), timeout):
            yield hop
            if hop.arrived or hop.stopped:
                return


# Linux puts the ICMP answer to a packet in that socket's error queue, so this needs no root and no raw socket.
IP_RECVERR, IPV6_RECVERR = 11, 25
FROM_ICMP, FROM_ICMP6 = 2, 3


def probe_linux(address, ttls, timeout):
    v6 = ":" in address
    hops = {ttl: Hop(ttl) for ttl in ttls}
    waiting = {}
    poll = select.poll()
    try:
        for ttl in ttls:
            for n in range(PROBES):
                s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
                s.setblocking(False)
                if v6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
                    s.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVERR, 1)
                else:
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                    s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
                waiting[s.fileno()] = s, ttl, time.perf_counter()
                poll.register(s, 0)  # errors are always reported
                try:
                    s.sendto(b"conn-watch", (address, FIRST_PORT + ttl * PROBES + n))
                except OSError as e:
                    raise CannotTrace(f"Nothing can be sent to {address}: {e.strerror}.") from e
        until = time.perf_counter() + timeout
        while waiting and (left := until - time.perf_counter()) > 0:
            for number, _ in poll.poll(left * 1000):
                s, ttl, sent = waiting.pop(number)
                poll.unregister(number)
                took = (time.perf_counter() - sent) * 1000
                _, extras, _, _ = s.recvmsg(512, 1024, socket.MSG_ERRQUEUE)
                for _, kind, data in extras:
                    if kind in (IP_RECVERR, IPV6_RECVERR):
                        note(hops[ttl], data, took, address)
                s.close()
    finally:
        for s, _, _ in waiting.values():
            s.close()
    return list(hops.values())


def note(hop, data, took, target):
    """Reads the kernel's sock_extended_err, which is followed by the address that the answer came from."""
    error, origin, kind, code = struct.unpack_from("=IBBB", data)
    if origin not in (FROM_ICMP, FROM_ICMP6):
        raise CannotTrace(f"This computer could not send the packet (error {error}).")
    if origin == FROM_ICMP:
        address = socket.inet_ntop(socket.AF_INET, data[20:24])  # 16 bytes of error, then family and port
        expired, unreachable, no_listener = kind == 11, kind == 3, code == 3
    else:
        address = socket.inet_ntop(socket.AF_INET6, data[24:40])
        expired, unreachable, no_listener = kind == 3, kind == 1, code == 4
    if address not in hop.addresses:
        hop.addresses.append(address)
    hop.times.append(took)
    if unreachable:
        if no_listener and address == target:
            hop.arrived = True  # it got there, and nothing listens on that port, which is what we hoped
        elif no_listener:
            hop.stopped = f"this router, not {target}, turned the packet away"
        else:
            hop.stopped = "this router has no way on, or is not allowed to pass it on"
    elif not expired:
        hop.stopped = f"unexpected answer (ICMP type {kind})"


class Options(ctypes.Structure):
    _fields_ = [
        ("ttl", ctypes.c_ubyte),
        ("tos", ctypes.c_ubyte),
        ("flags", ctypes.c_ubyte),
        ("size", ctypes.c_ubyte),
        ("data", ctypes.c_void_p),
    ]


class EchoReply(ctypes.Structure):
    _fields_ = [
        ("address", ctypes.c_uint32), ("status", ctypes.c_uint32), ("round_trip", ctypes.c_uint32),
        ("data_size", ctypes.c_ushort), ("reserved", ctypes.c_ushort), ("data", ctypes.c_void_p), ("options", Options),
    ]  # fmt: skip


def probe_windows(address, ttls, timeout):
    """Uses the ping service of Windows, which any user may call. A raw socket would need an administrator."""
    if ":" in address:
        raise CannotTrace("On Windows, conn-watch only traces to IPv4 addresses.")
    api = ctypes.WinDLL("iphlpapi", use_last_error=True)
    api.IcmpCreateFile.restype = ctypes.c_void_p
    api.IcmpSendEcho.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_ushort, ctypes.POINTER(Options), ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
    ]  # fmt: skip
    api.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
    (target,) = struct.unpack("=I", socket.inet_aton(address))

    def send(ttl):
        handle = api.IcmpCreateFile()
        try:
            room = ctypes.create_string_buffer(ctypes.sizeof(EchoReply) + 64)
            sent = time.perf_counter()
            answers = api.IcmpSendEcho(
                handle, target, b"conn-watch", 10, ctypes.byref(Options(ttl=ttl)), room, len(room), int(timeout * 1000)
            )
            took = (time.perf_counter() - sent) * 1000
            return ttl, EchoReply.from_buffer_copy(room) if answers else None, took
        finally:
            api.IcmpCloseHandle(handle)

    hops = {ttl: Hop(ttl) for ttl in ttls}
    with ThreadPoolExecutor(len(ttls) * PROBES) as pool:
        for ttl, reply, took in pool.map(send, [ttl for ttl in ttls for _ in range(PROBES)]):
            note_windows(hops[ttl], reply, took)
    return list(hops.values())


def note_windows(hop, reply, took):
    if reply is None:
        return
    address = socket.inet_ntoa(struct.pack("=I", reply.address))
    if address not in hop.addresses:
        hop.addresses.append(address)
    hop.times.append(took)
    if reply.status == 0:
        hop.arrived = True
    elif reply.status in (11002, 11003, 11004, 11005):
        hop.stopped = "this router has no way on, or is not allowed to pass it on"
