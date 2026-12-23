"""The command line."""

import argparse
import json
import sys
import time
from collections import Counter
from contextlib import closing
from datetime import datetime
from pathlib import Path

from connwatch import paths, report, rules, sources, trace, whois
from connwatch.connection import STATES
from connwatch.history import History, default_path

WEEK = 7 * 24 * 3600


def parser():
    top = argparse.ArgumentParser(prog="conn-watch", description="Shows what this computer is connected to, and points out what looks odd.")
    top.add_argument("--history", type=Path, default=default_path(), help="where to keep what has been seen (default: %(default)s)")
    commands = top.add_subparsers(dest="command", required=True)

    now = commands.add_parser("now", help="look once. Ends with code 1 if something is worth a look")
    now.add_argument("--all", action="store_true", help="list every connection, not only the odd ones")
    now.add_argument("--json", action="store_true", help="print it for another program to read")
    learn = commands.add_parser("learn", help="take what is there now as normal")
    learn.add_argument("--program", help="only for this program")
    for command in (now, learn):
        command.add_argument(
            "--from", dest="netstat", type=Path, metavar="FILE", help="read a saved 'netstat -ano' from a Windows computer instead"
        )
        command.add_argument("--tasks", type=Path, metavar="FILE", help="the 'tasklist /fo csv /nh' saved with it")

    watch = commands.add_parser("watch", help="keep looking, and say when something new is odd")
    watch.add_argument("--every", type=seconds, default=5, metavar="SECONDS")
    watch.add_argument("--times", type=int, metavar="N", help="stop after N looks")

    path = commands.add_parser("trace", help="map the path to a computer, with who owns each part")
    path.add_argument("host")
    path.add_argument("--no-whois", action="store_true", help="don't ask who owns the addresses")
    owner = commands.add_parser("whois", help="say who an address belongs to")
    owner.add_argument("address", help="an address, or the name of a computer")
    page = commands.add_parser("report", help="write what is there now, and paths, as a web page")
    page.add_argument("file", type=Path)
    page.add_argument("--trace", action="append", default=[], metavar="HOST", help="add the path to this computer. Can be repeated")
    return top


def seconds(text):
    value = float(text)
    if not 1 <= value <= 3600:
        raise argparse.ArgumentTypeError("choose from 1 to 3600 seconds")
    return value


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a Windows console can't show every letter
    args = parser().parse_args(argv)
    try:
        with closing(History(args.history)) as history:
            return {"now": now, "learn": learn, "watch": watch, "trace": trace_path, "whois": who, "report": write_report}[args.command](
                args, history
            )
    except (sources.CannotRead, trace.CannotTrace, whois.NoAnswer) as e:
        print(e, file=sys.stderr)
        return 2
    except OSError as e:
        print(f"{e.filename}: {e.strerror}" if e.filename else e, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


def read(args):
    if args.netstat:
        programs = sources.read_tasklist(args.tasks.read_text(errors="replace")) if args.tasks else {}
        return sources.read_netstat(args.netstat.read_text(errors="replace"), programs)
    return sources.snapshot()


def line(c):
    here = report.place(c.local, c.local_port)
    there = f" -> {report.place(c.remote, c.remote_port)}" if c.remote else ""
    return f"{c.who}  {c.protocol} {here}{there}  {c.state}"


def show(flagged):
    for c, reasons in flagged:
        print(line(c))
        for reason in reasons:
            print(f"    {reason.text}")


def now(args, history):
    connections = read(args)
    if not args.netstat:  # another computer's connections are not part of this one's history
        history.record(connections, time.time())
    flagged = rules.judge(connections, history, time.time())
    if args.json:
        reasons = {c: [{"rule": r.rule, "text": r.text} for r in found] for c, found in flagged}
        print(json.dumps([{**c.__dict__, "reasons": reasons.get(c, [])} for c in connections if args.all or c in reasons], indent=2))
        return 1 if flagged else 0
    if args.all:
        for c in sorted(connections, key=lambda c: (c.state != "LISTEN", c.who.lower(), c.local_port)):
            print(line(c))
        print()
        for state, count in Counter(c.state for c in connections).most_common():
            print(f"{count:4}  {state:<12} {STATES.get(state, '')}")
        print()
    show(flagged)
    print(
        f"{len(flagged)} of {len(connections)} connections worth a look." if flagged else f"Nothing odd in {len(connections)} connections."
    )
    if not history.has_learned():
        print("Run 'conn-watch learn' while all is well, and new ports and new places will be pointed out too.")
    return 1 if flagged else 0


def learn(args, history):
    connections = [c for c in read(args) if not args.program or c.program == args.program]
    print(f"Learned {history.learn(connections)} new things as normal.")
    return 0


def watch(args, history):
    told = set()
    looks = 0
    while args.times is None or looks < args.times:
        if looks:
            time.sleep(args.every)
        looks += 1
        moment = time.time()
        connections = sources.snapshot()
        history.record(connections, moment)
        for c, reasons in rules.judge(connections, history, moment, looked_every=args.every):
            place = c.program, c.remote or c.local, c.remote_port or c.local_port
            fresh = [r for r in reasons if (place, r.rule) not in told]  # each thing is said once
            told.update((place, r.rule) for r in fresh)
            if fresh:
                print(f"{datetime.now():%H:%M:%S}  ", end="")
                show([(c, fresh)])
                sys.stdout.flush()
        if looks % 1000 == 0:
            history.forget_before(moment - WEEK)
    return 1 if told else 0


def find_path(host, history, with_owners=True):
    address = trace.resolve(host)
    hops = list(trace.trace(address))
    while hops and not hops[-1].addresses and len(hops) > 1 and not hops[-2].addresses:
        hops.pop()  # one line of silence says as much as twenty
    return address, paths.name_hops(hops, owners=whois.Owners(history)) if with_owners else [paths.Step(h, "") for h in hops]


def trace_path(args, history):
    address, steps = find_path(args.host, history, not args.no_whois)
    print(f"Path to {args.host}" + (f" ({address})" if address != args.host else ""))
    width = max((len(a) for s in steps for a in s.hop.addresses), default=9)
    for step in steps:
        hop = step.hop
        if not hop.addresses:
            print(f"{hop.ttl:3}  {'no answer':<{width}}")
            continue
        print(f"{hop.ttl:3}  {hop.addresses[0]:<{width}}  {hop.best:7.1f} ms  {step.owner}".rstrip())
        for other in hop.addresses[1:]:
            print(f"     {other}")
        if hop.stopped:
            print(f"     stopped: {hop.stopped}")
    if not args.no_whois:
        print("\nthis computer -> " + " -> ".join(f"{s.owner} ({s.hops})" for s in paths.stretches(steps)))
    if steps[-1].hop.arrived:
        return 0
    if not steps[-1].hop.stopped:
        print("It did not answer. Many computers don't, so this alone does not mean that it is down.")
    return 1


def who(args, history):
    owner = whois.Owners(history).of(trace.resolve(args.address))
    print(f"{owner}\n{owner.first} to {owner.last}" if owner else "That is a private address, so no registry has it.")
    return 0


def write_report(args, history):
    connections = sources.snapshot()
    moment = time.time()
    history.record(connections, moment)
    found = [(host, paths.stretches(find_path(host, history)[1])) for host in args.trace]
    when = datetime.now().strftime("%d %B %Y, %H:%M")
    args.file.write_text(report.page(when, connections, rules.judge(connections, history, moment), found), encoding="utf-8")
    print(f"Wrote {args.file}.")
    return 0
