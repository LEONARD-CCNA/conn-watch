# conn-watch

Shows what your computer is connected to, points out what looks odd and says why, and maps the path to another computer with the name of whoever owns each part of it. Python with nothing to install, on Linux and Windows.

It grew out of a network security practical at KCA University: list the open connections with netstat, decide which ones look suspicious, then trace the path to a site and look up who owns every hop. This does the listing, the looking up and the first pass at deciding.

## Try it

You need Python 3.11 or later. The sample is a saved netstat from an imaginary Windows computer.

```bash
python -m connwatch now --from sample/netstat.txt --tasks sample/tasklist.csv
```

```text
helper32.exe  tcp 192.168.1.23:50390 -> 198.51.100.77:6667  ESTABLISHED
    port 6667 is IRC, once common for controlling infected computers
1 of 14 connections worth a look.
Run 'conn-watch learn' while all is well, and new ports and new places will be pointed out too.
```

Then on your own computer:

```bash
python -m connwatch now --all            # everything, and what each state means
python -m connwatch learn                # this is normal
python -m connwatch watch                # keep looking, and say when something new is odd
python -m connwatch trace example.com    # the path there
python -m connwatch whois 8.8.8.8        # one owner
python -m connwatch report today.html --trace example.com
```

`pip install .` adds a `conn-watch` command. `now` ends with code 1 when something is worth a look, so a scheduled job can use it. On Linux, run it with `sudo` to see the names of programs that belong to other users.

## What is pointed out

| Rule | When |
| --- | --- |
| New port | A program listens on a port that was not there when you ran `learn`. It says whether other computers can reach it |
| New place | A program talks to a part of the internet (a /24, or a /48 for IPv6) that it did not talk to before |
| Odd port | A connection out to port 23, 445, 1337, 3389, 4444, 5555, 6667 or 31337 |
| Long | One connection to the internet stays open for an hour |
| Clockwork | A program connects to the same place at even gaps, six times or more. People don't, and programs that call home do |
| Crowd | 20 connections from one program to one address |
| Knocking | One program waits for 20 answers at once, as a port scan would |
| Half open | 50 unfinished connections to one port, as in a SYN flood |

Each one is a question, not a verdict. A chat program keeps connections open all day and an update checker runs on a timer. `learn --program NAME` tells it that one program is fine.

## How the path is found

Every packet carries a TTL, and each router on the way takes one off. The router that reaches zero drops the packet and writes back to say so, which gives its address away. Sending packets with a TTL of 1, 2, 3 and so on finds the routers in order.

Most tools need an administrator for this. conn-watch doesn't:

- **Linux:** it sends ordinary UDP packets and asks the kernel to keep the ICMP answers (`IP_RECVERR`), for IPv4 and IPv6.
- **Windows:** it calls the service behind `ping` (`IcmpSendEcho`), for IPv4.

It tries six hops at a time with three packets each, so a path takes a few seconds. An address that says "nobody listens here" only counts as the end if it is the address asked for. Some firewalls answer that way in someone else's name.

The owner of each address comes from IANA, which says which of the five registries to ask, and then from that registry. A reply may name any server as the next one, so only the five are followed. Answers are kept for a month by network, because the registries limit how often you may ask.

## What it keeps

One SQLite file in your own folder (`--history` moves it) holds what you called normal, who was connected and when for the last week of watching, and the owners it looked up. Nothing leaves the computer except the packets of a trace and the questions to the registries.

## Tests

```bash
python -m unittest
sudo tests/routers.sh python3    # Linux: builds two routers and traces through them
```

CI runs on Linux and Windows. `routers.sh` builds four computers in a row from network namespaces, checks the path over IPv4 and IPv6, then takes a route away and checks that the trace says where it stopped.

## Not covered

- macOS.
- It sees connections, not what is inside them, and only the ones that are open when it looks. A connection shorter than the gap between looks is missed.
- A program that hides itself from the operating system is hidden from this too.
