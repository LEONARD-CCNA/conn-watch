"""Writes what was found as one HTML page that needs nothing else, so it can be kept or sent to someone."""

from html import escape

STYLE = """
:root { color-scheme: light dark; --page: light-dark(#f7f8f9, #121619); --card: light-dark(#fff, #1b2125); --ink: light-dark(#1c2429, #e6eaec);
  --soft: light-dark(#5b6870, #9eabb3); --line: light-dark(#d8dee2, #333d44); --blue: light-dark(#257de0, #6cabf2); --red: light-dark(#b3261e, #ff9a90); }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 1100px; padding: 1.5rem 1rem 3rem; background: var(--page); color: var(--ink); font: 16px/1.5 system-ui, sans-serif; }
h1 { font-size: 1.5rem; margin: 0; } h2 { font-size: 1.15rem; margin: 2rem 0 .6rem; }
.soft { color: var(--soft); }
.box { background: var(--card); border: 1px solid var(--line); border-radius: 8px; overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: .45rem .75rem; border-bottom: 1px solid var(--line); vertical-align: top; }
tr:last-child > * { border-bottom: 0; } th { font-size: .82rem; color: var(--soft); }
.n { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
ul { margin: 0; padding-left: 1.1rem; } .flag { border-left: 4px solid var(--red); }
.path { display: flex; flex-wrap: wrap; gap: .5rem; list-style: none; padding: .9rem; margin: 0; align-items: stretch; }
.path li { border: 1px solid var(--line); border-top: 4px solid var(--blue); border-radius: 6px; padding: .5rem .8rem; }
.path li.silent { border-style: dashed; border-top-color: var(--soft); }
.path .arrow { border: 0; padding: .5rem 0; align-self: center; color: var(--soft); }
.path span { display: block; font-size: .85rem; color: var(--soft); }
.bar { display: block; height: 8px; border-radius: 0 4px 4px 0; background: var(--blue); min-width: 2px; }
.time { width: 40%; min-width: 9rem; }
"""


def place(address, port):
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def flagged_table(flagged):
    if not flagged:
        return "<p>Nothing stood out.</p>"
    rows = "".join(
        f'<tr class="flag"><td>{escape(c.who)}</td><td>{escape(place(c.remote or c.local, c.remote_port or c.local_port))}</td>'
        f"<td><ul>{''.join(f'<li>{escape(r.text)}</li>' for r in reasons)}</ul></td></tr>"
        for c, reasons in flagged
    )
    return (
        f'<div class="box"><table><thead><tr><th>Program</th><th>Address</th><th>Why</th></tr></thead><tbody>{rows}</tbody></table></div>'
    )


def connection_table(connections):
    rows = "".join(
        f"<tr><td>{escape(c.who)}</td><td>{c.protocol}</td><td>{escape(place(c.local, c.local_port))}</td>"
        f"<td>{escape(place(c.remote, c.remote_port)) if c.remote else ''}</td><td>{escape(c.state)}</td></tr>"
        for c in connections
    )
    head = "<tr><th>Program</th><th></th><th>Here</th><th>There</th><th>State</th></tr>"
    return f'<div class="box"><table><thead>{head}</thead><tbody>{rows}</tbody></table></div>'


def path_section(target, stretches):
    parts = ["<li>This computer</li>"]
    for s in stretches:
        silent = ' class="silent"' if s.owner == "no answer" else ""
        parts.append(f'<li class="arrow" aria-hidden="true">&rarr;</li><li{silent}>{escape(s.owner)}<span>{s.hops}</span></li>')
    steps = [step for s in stretches for step in s.steps]
    slowest = max((step.hop.best or 0 for step in steps), default=0) or 1
    rows = "".join(
        f'<tr><td class="n">{step.hop.ttl}</td><td>{escape(", ".join(step.hop.addresses) or "no answer")}</td><td>{escape(step.owner if step.hop.addresses else "")}</td>'
        + (
            f'<td class="n">{step.hop.best:.1f} ms</td><td class="time"><span class="bar" style="width:{100 * step.hop.best / slowest:.1f}%"></span></td>'
            if step.hop.best is not None
            else "<td></td><td></td>"
        )
        + "</tr>"
        for step in steps
    )
    head = '<tr><th class="n">Hop</th><th>Address</th><th>Owner</th><th class="n">Best time</th><th></th></tr>'
    return f'<h2>Path to {escape(target)}</h2><div class="box"><ol class="path">{"".join(parts)}</ol><table><thead>{head}</thead><tbody>{rows}</tbody></table></div>'


def page(when, connections, flagged, paths):
    """``paths`` is a list of (target, stretches)."""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connections, {escape(when)}</title>
<style>{STYLE}</style>
</head>
<body>
<h1>Connections</h1>
<p class="soft">{escape(when)}. {len(connections)} in all, {len(flagged)} worth a look.</p>
<h2>Worth a look</h2>
{flagged_table(flagged)}
{"".join(path_section(target, s) for target, s in paths)}
<h2>Everything</h2>
{connection_table(connections)}
</body>
</html>
"""
