"""``ssh-tun viz``: the configured tunnels as a GraphViz graph.

Each host is a node listing its ports.  A port is either a tunnel's
entrance (where a forward listens) or the service it leads to.  Each
forward is an edge from the entrance to the service, colored by tunnel:
solid for ``-L`` (ssh runs from the entrance's host), dashed for ``-R``
(ssh runs from the service's host).
"""

from __future__ import annotations

import hashlib
import html
import re
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ssh_tun.config import Config, Link

# Okabe-Ito, distinguishable with the common color vision deficiencies
PALETTE = ["#0072B2", "#D55E00", "#009E73", "#CC79A7", "#E69F00", "#56B4E9", "#000000", "#F0E442"]
LOCAL_NAMES = {"localhost", "127.0.0.1", "::1", "ip6-localhost"}
SERVICES = {143: "imap", 22000: "syncthing", 8384: "syncthing web", 3128: "http proxy", 5432: "postgresql"}
FORMATS = ("png", "pdf", "svg", "dot")


def service_name(port: str) -> str:
    if not port.isdigit():
        return ""
    if name := SERVICES.get(int(port)):
        return name
    try:
        return socket.getservbyport(int(port), "tcp")
    except OSError:
        return ""


def split_forward(kind: str, spec: str) -> tuple[str, tuple[str, str] | None]:
    """(what listens: port or socket path, (target host, port or path) or None for SOCKS)."""
    rest = re.sub(r"^\[[^\]]*\]:", "", spec)  # [ipv6 bind]:
    if kind == "dynamic":
        return rest.split(":")[-1], None
    if rest.startswith("/"):
        listen, _, target = rest.partition(":")
    else:
        fields = rest.split(":", 2)
        if len(fields) == 1:  # -R [bind:]port: SOCKS on the far side
            return fields[0], None
        if len(fields) == 3 and not fields[1].isdigit() and fields[0].isdigit():
            listen, target = fields[0], f"{fields[1]}:{fields[2]}"  # port:host:hostport
        elif len(fields) == 3:
            listen, target = fields[1], fields[2]  # bind:port:host:hostport or bind:port:/socket
        else:
            listen, target = fields[0], fields[1]  # port:/socket
    if target.startswith("/"):
        return listen, ("localhost", target)
    m = re.match(r"^\[([^\]]+)\]:(.+)$", target) or re.match(r"^([^:]+):(.+)$", target)
    if not m:
        return listen, ("localhost", target)
    return listen, (m.group(1), m.group(2))


@dataclass
class Box:
    name: str
    title: str
    subtitle: str = ""
    ports: dict[str, dict] = field(default_factory=dict)  # port -> {"entrance": bool, "service": bool, "clash"}

    def port(self, p: str, role: str) -> str:
        cell = self.ports.setdefault(p, {"entrance": False, "service": False, "clash": False})
        cell[role] = True
        return port_id(p)


def port_id(p: str) -> str:
    return f"p{p}" if p.isdigit() else "s" + hashlib.sha1(p.encode()).hexdigest()[:10]


def _id(name: str) -> str:
    return '"' + name.replace('"', r"\"") + '"'


def to_dot(cfg: Config, tunnels: list[str] | None = None, groups: list[str] = (), all_hosts: bool = False,
           labels: bool = False) -> str:
    links: list[Link] = [lk for lk in cfg.all_links() if not tunnels or lk.tunnel.name in tunnels]
    names = list(dict.fromkeys(lk.tunnel.name for lk in links))
    color = {n: PALETTE[i % len(PALETTE)] for i, n in enumerate(names)}
    boxes: dict[str, Box] = {}

    def host_box(name: str) -> Box:
        if name not in boxes:
            h = cfg.hosts[name]
            boxes[name] = Box(name, name, " ".join(h.tags))
        return boxes[name]

    if all_hosts:
        for h in cfg.hosts:
            host_box(h)
    clashes = set()
    seen: dict[tuple[str, str], str] = {}
    for lk in links:
        for key in lk.listeners():
            if key in seen and seen[key] != lk.name:
                clashes.add(key)
            seen.setdefault(key, lk.name)

    edges = []
    for lk in links:
        flag = {"local": "-L", "remote": "-R", "dynamic": "-D"}
        for kind, spec in lk.forwards:
            listen, target = split_forward(kind, spec)
            # -L and -D listen on the ssh client (src), -R on the server (dst)
            near, far = (lk.dst, lk.src) if kind == "remote" else (lk.src, lk.dst)
            entrance = host_box(near.name)
            eport = entrance.port(listen, "entrance")
            if (near.name, f"tcp:{listen}" if listen.isdigit() else f"unix:{listen}") in clashes:
                entrance.ports[listen]["clash"] = True
            if target is None:  # SOCKS: anywhere the far host can reach
                head = f"{_id(host_box(far.name).name)}:title"
                label = f"{lk.tunnel.name} {flag[kind]} SOCKS"
            else:
                thost, tport = target
                if thost in LOCAL_NAMES or thost == far.name:
                    box = host_box(far.name)
                else:
                    key = f"{thost} (via {far.name})"
                    box = boxes.setdefault(key, Box(key, thost, f"reached from {far.name}"))
                head = f"{_id(box.name)}:{box.port(tport, 'service')}"
                label = f"{lk.tunnel.name} {flag[kind]}"
            style = "dashed" if kind == "remote" else "solid"
            tip = f"{lk.name} from {lk.src.name}: {flag[kind]} {spec}"
            tail = f"{_id(entrance.name)}:{eport}"
            # Declared in the ssh direction (client -> server) so dot puts ssh
            # clients left of servers; -R arrows are drawn reversed.
            a, b, direction = (head, tail, "back") if kind == "remote" else (tail, head, "forward")
            c = _id(color[lk.tunnel.name])
            text = f"label={_id(label)}, " if labels else ""
            edges.append(f"  {a} -> {b} [color={c}, fontcolor={c}, style={style}, dir={direction}, {text}"
                         f"tooltip={_id(tip)}];")

    out = ["digraph ssh_tun {",
           ('  graph [rankdir=LR, fontname="Helvetica", nodesep=0.4, ranksep=1.6, '
            'label="ssh-tun tunnels", labelloc=t, fontsize=16];'),
           '  node [shape=plain, fontname="Helvetica", fontsize=11];',
           '  edge [fontname="Helvetica", fontsize=9, arrowsize=0.7];']  # fmt: skip
    placed = set()
    for g in groups:
        members = [b for b in boxes.values() if b.name in cfg.hosts and g in cfg.hosts[b.name].tags
                   and b.name not in placed]  # fmt: skip
        if not members:
            continue
        out.append(f'  subgraph "cluster_{g}" {{ label={_id(g)}; style="rounded,dashed"; color="#888888";')
        for b in members:
            out.append("  " + _node(b))
            placed.add(b.name)
        out.append("  }")
    out += [_node(b) for b in boxes.values() if b.name not in placed]
    out += edges
    out.append(_legend(cfg, names, color))
    out.append("}")
    return "\n".join(out) + "\n"


def _node(b: Box) -> str:
    rows = [f'<TR><TD PORT="title" BGCOLOR="#e8e8e8"><B>{html.escape(b.title)}</B>'
            + (f'<BR/><FONT POINT-SIZE="9">{html.escape(b.subtitle)}</FONT>' if b.subtitle else "")
            + "</TD></TR>"]  # fmt: skip

    def order(p: str):
        return (0, int(p)) if p.isdigit() else (1, p)

    for p in sorted(b.ports, key=order):
        cell = b.ports[p]
        pid = port_id(p)
        name = service_name(p) if cell["service"] else ""
        text = html.escape(p) + (f' <FONT POINT-SIZE="9">{html.escape(name)}</FONT>' if name else "")
        if cell["clash"]:
            attrs = 'BGCOLOR="#ffcccc" COLOR="red"'
            text += ' <FONT POINT-SIZE="9" COLOR="red">CLASH</FONT>'
        elif cell["service"] and not cell["entrance"]:
            attrs = 'BGCOLOR="#dceefb"'
        else:
            attrs = 'BGCOLOR="white"'
        rows.append(f'<TR><TD PORT="{pid}" {attrs}>{text}</TD></TR>')
    table = '<TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" CELLPADDING="4">' + "".join(rows) + "</TABLE>"
    return f"  {_id(b.name)} [label=<{table}>];"


def _legend(cfg: Config, names: list[str], color: dict[str, str]) -> str:
    rows = ['<TR><TD COLSPAN="3" BGCOLOR="#e8e8e8"><B>tunnels</B></TD></TR>']
    for n in names:
        t = cfg.tunnels[n]
        rows.append(f'<TR><TD BGCOLOR="{color[n]}">   </TD><TD ALIGN="LEFT">{html.escape(n)}</TD>'
                    f'<TD ALIGN="LEFT">{html.escape(t.src.text)} → {html.escape(t.dst.text)}, '
                    f'{t.keep}</TD></TR>')  # fmt: skip
    rows.append(
        '<TR><TD COLSPAN="3" ALIGN="LEFT">arrows go from where a forward listens to where it leads<BR ALIGN="LEFT"/>'
        'solid: -L, it listens on the ssh client<BR ALIGN="LEFT"/>'
        'dashed: -R, it listens on the ssh server<BR ALIGN="LEFT"/>'
        'ssh clients are placed left of their servers<BR ALIGN="LEFT"/>'
        'white: tunnel entrance; blue: service; red: two links want it<BR ALIGN="LEFT"/></TD></TR>'
    )
    table = '<TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" CELLPADDING="4">' + "".join(rows) + "</TABLE>"
    return f'  "legend" [label=<{table}>];'


def render(dot: str, out: Path, fmt: str | None = None) -> None:
    fmt = fmt or out.suffix.lstrip(".").lower()
    if fmt not in FORMATS:
        raise ValueError(f"can't tell the format of {out}: use -T {'|'.join(FORMATS)}")
    if fmt == "dot":
        out.write_text(dot)
        return
    try:
        r = subprocess.run(["dot", f"-T{fmt}", "-o", str(out)], input=dot, capture_output=True, text=True)
    except FileNotFoundError:
        raise RuntimeError("GraphViz's `dot` isn't installed; write a .dot file and render it elsewhere") from None
    if r.returncode:
        raise RuntimeError(f"dot failed: {r.stderr.strip()}")
