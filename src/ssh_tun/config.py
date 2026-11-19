"""The config file: hosts, their tags, and tunnel rules.

One file is shared by every host (vcsh, git, syncthing ...).  Each host picks
out the tunnels it starts: those whose ``from`` selector matches it.  A rule
and one destination host make a *link*, which is one ssh process.

    [hosts.haiku]
    tags = ["home", "desktop", "seat"]
    id = 1                          # for port arithmetic, see vars

    [tunnels.syncthing]
    from = "home+seat"              # every host tagged both home and seat
    to = "work+desktop"
    keep = "always"
    vars = { port = "22000 + 10*to_id + from_id" }
    local = ["{port}:localhost:22000"]
    remote = ["{port}:localhost:22000"]
"""

from __future__ import annotations

import ast
import hashlib
import operator
import os
import re
import socket
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
KEEPS = ("always", "session", "manual")
KINDS = (("local", "-L"), ("remote", "-R"), ("dynamic", "-D"))
# No setting can make ssh-tun try to connect more often than this, on any
# link or across all of them: bursts of failed ssh logins get the client's
# whole network blocked by some sites' intrusion detection.
FLOOR = 5.0


class ConfigError(Exception):
    pass


def config_path() -> Path:
    if p := os.environ.get("SSH_TUN_CONFIG"):
        return Path(p).expanduser()
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "ssh-tun" / "config.toml"


def runtime_dir() -> Path:
    base = os.environ.get("XDG_RUNTIME_DIR") or f"/tmp/ssh-tun-{os.getuid()}"
    d = Path(base) / "ssh-tun"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def local_hostname() -> str:
    return os.environ.get("SSH_TUN_HOST") or socket.gethostname().split(".")[0]


# ---- settings -----------------------------------------------------------------


@dataclass
class Settings:
    backoff_min: float = 10.0  # first wait after a failure
    backoff_max: float = 900.0  # waits double up to this
    backoff_factor: float = 2.0
    stable_after: float = 60.0  # a connection up this long resets the backoff
    attempt_gap: float = FLOOR  # between any two connection attempts on this host
    connect_timeout: int = 30
    alive_interval: int = 30  # ServerAliveInterval
    alive_count: int = 3  # ServerAliveCountMax
    ssh: str = "ssh"
    ssh_options: list[str] = field(default_factory=list)
    ssh_include: str = "~/.ssh/config.ssh-tun"  # generated Host aliases; "" for none
    reclaim: bool = True

    @classmethod
    def from_dict(cls, d: dict) -> Settings:
        s = cls()
        known = set(cls.__dataclass_fields__)
        for k, v in d.items():
            if k not in known:
                raise ConfigError(f"[settings]: unknown key {k!r}")
            want = type(getattr(s, k))
            if want is float and isinstance(v, int) and not isinstance(v, bool):
                v = float(v)
            if not isinstance(v, want) or (want is int and isinstance(v, bool)):
                raise ConfigError(f"[settings] {k}: expected {want.__name__}, got {v!r}")
            setattr(s, k, v)
        for k in ("backoff_min", "backoff_max", "attempt_gap"):
            if getattr(s, k) < FLOOR:
                raise ConfigError(f"[settings] {k} must be at least {FLOOR:g} seconds")
        if s.backoff_factor < 1:
            raise ConfigError("[settings] backoff_factor must be at least 1")
        if s.backoff_max < s.backoff_min:
            raise ConfigError("[settings] backoff_max is less than backoff_min")
        return s


# ---- hosts and selectors ------------------------------------------------------


@dataclass
class Host:
    name: str
    tags: list[str] = field(default_factory=list)
    id: int | None = None
    ssh: str = ""  # destination when a tunnel goes TO this host; default: name
    aliases: list[str] = field(default_factory=list)  # hostnames that mean this host
    declared: bool = True

    def __post_init__(self):
        self.ssh = self.ssh or self.name

    def has(self, term: str) -> bool:
        return term in ("*", "any") or term == self.name or term in self.tags


@dataclass
class Selector:
    """Which hosts: ``"a+b, c+!d"`` is (a and b) or (c and not d).

    A term is a host name, a tag, or ``*``.  A list of strings is the same
    as joining them with commas.
    """

    text: str
    alternatives: list[list[tuple[bool, str]]]

    @classmethod
    def parse(cls, value, where: str) -> Selector:
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
            raise ConfigError(f"{where}: expected a host selector string, like \"home+seat\"")
        alts = []
        for alt in ",".join(value).split(","):
            terms = []
            for t in alt.split("+"):
                t = t.strip()
                neg = t.startswith("!")
                t = t[1:].strip() if neg else t
                if not t or not (t in ("*", "any") or NAME_RE.match(t)):
                    raise ConfigError(f"{where}: bad selector {','.join(value)!r}")
                terms.append((neg, t))
            alts.append(terms)
        return cls(", ".join(value), alts)

    def matches(self, host: Host) -> bool:
        return any(all(host.has(t) != neg for neg, t in alt) for alt in self.alternatives)


# ---- expressions ---------------------------------------------------------------

_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}  # fmt: skip


def check_expr(expr: str, where: str) -> ast.expr:
    try:
        tree = ast.parse(expr.strip(), mode="eval").body
    except SyntaxError:
        raise ConfigError(f"{where}: can't parse {expr!r}") from None
    for node in ast.walk(tree):
        if not isinstance(node, (ast.BinOp, ast.UnaryOp, ast.Constant, ast.Name, ast.USub, ast.UAdd,
                                 ast.Load, *_OPS)):  # fmt: skip
            raise ConfigError(f"{where}: only integers, names and + - * // % are allowed in {expr!r}")
        if isinstance(node, ast.Constant) and not (isinstance(node.value, int) and not isinstance(node.value, bool)):
            raise ConfigError(f"{where}: only integers are allowed in {expr!r}")
    return tree


def evaluate(expr: str, names: dict, where: str):
    """Evaluate integer arithmetic over ``names``; a bare name may also be a string."""
    if (bare := expr.strip()) in names:  # also `from`, a Python keyword
        if names[bare] is None:
            raise ConfigError(f"{where}: {bare} is not set: give the host an `id`")
        return names[bare]

    def ev(n: ast.expr):
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            if n.id not in names:
                raise ConfigError(f"{where}: unknown name {n.id!r} in {expr!r} (have {', '.join(sorted(names))})")
            v = names[n.id]
            if v is None:
                raise ConfigError(f"{where}: {n.id} is not set: give the host an `id`")
            return v
        if isinstance(n, ast.UnaryOp):
            v = ev(n.operand)
            return -v if isinstance(n.op, ast.USub) else v
        a, b = ev(n.left), ev(n.right)
        if not (isinstance(a, int) and isinstance(b, int)):
            raise ConfigError(f"{where}: arithmetic needs integers in {expr!r}")
        try:
            return _OPS[type(n.op)](a, b)
        except ZeroDivisionError:
            raise ConfigError(f"{where}: division by zero in {expr!r}") from None

    return ev(check_expr(expr, where))


_PLACEHOLDER = re.compile(r"\{([^{}]+)\}")


def expand(template: str, names: dict, where: str) -> str:
    return _PLACEHOLDER.sub(lambda m: str(evaluate(m.group(1), names, where)), template)


# ---- forwards ------------------------------------------------------------------


def listener(kind: str, spec: str, where: str) -> str:
    """What a forward binds: ``tcp:PORT`` or ``unix:PATH`` (the bind address is ignored)."""
    rest = spec
    if rest.startswith("["):  # [ipv6]:port...
        end = rest.find("]:")
        if end < 0:
            raise ConfigError(f"{where}: bad forward {spec!r}")
        rest = rest[end + 2 :]
        fields = rest.split(":")
        port = fields[0]
    else:
        fields = rest.split(":")
        if fields[0].startswith("/"):
            return f"unix:{fields[0]}"
        if kind == "dynamic" or len(fields) == 1:
            port = fields[-1] if kind == "dynamic" else fields[0]
            if kind == "dynamic" and len(fields) > 2:
                raise ConfigError(f"{where}: bad dynamic forward {spec!r}, want [BIND:]PORT")
        elif len(fields) == 4 or (len(fields) == 3 and fields[2].startswith("/")):
            port = fields[1]  # bind:port:host:hostport, bind:port:/socket
        elif len(fields) in (2, 3):
            port = fields[0]  # port:/socket, port:host:hostport
        else:
            raise ConfigError(f"{where}: bad forward {spec!r}")
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ConfigError(f"{where}: bad port {port!r} in forward {spec!r}")
    if kind != "dynamic" and len(fields) == 1 and kind == "local":
        raise ConfigError(f"{where}: local forward {spec!r} has no destination")
    return f"tcp:{int(port)}"


# ---- tunnels -------------------------------------------------------------------


@dataclass
class Alias:
    """An ssh ``Host`` block written where a tunnel lands, so you can ``ssh NAME`` through it."""

    name: str
    port: str
    on: str  # "to" or "from"
    user: str | None = None
    options: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict, where: str, has_remote: bool) -> Alias:
        unknown = set(d) - {"name", "port", "user", "on", "options"}
        if unknown:
            raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
        if not isinstance(d.get("name"), str) or "port" not in d:
            raise ConfigError(f"{where}: needs name and port")
        on = d.get("on", "to" if has_remote else "from")
        if on not in ("to", "from"):
            raise ConfigError(f"{where}: on must be \"to\" or \"from\"")
        opts = d.get("options", {})
        if not isinstance(opts, dict):
            raise ConfigError(f"{where}: options must be a table")
        return cls(d["name"], str(d["port"]), on, d.get("user"), {k: str(v) for k, v in opts.items()})


@dataclass
class Tunnel:
    name: str
    src: Selector
    dst: Selector
    keep: str = "manual"
    description: str = ""
    local: list[str] = field(default_factory=list)
    remote: list[str] = field(default_factory=list)
    dynamic: list[str] = field(default_factory=list)
    vars: dict[str, str] = field(default_factory=dict)
    reclaim: bool = True
    ssh_options: list[str] = field(default_factory=list)
    alias: Alias | None = None

    @classmethod
    def from_dict(cls, name: str, d: dict, settings: Settings) -> Tunnel:
        where = f"[tunnels.{name}]"
        if not NAME_RE.match(name):
            raise ConfigError(f"{where}: names may only use letters, digits, - and _")
        known = {"from", "to", "keep", "description", "local", "remote", "dynamic", "vars", "reclaim",
                 "ssh_options", "alias"}  # fmt: skip
        if unknown := set(d) - known:
            raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
        for k in ("from", "to"):
            if k not in d:
                raise ConfigError(f"{where}: needs `{k}`")
        keep = d.get("keep", "manual")
        if keep is True:
            keep = "always"
        elif keep is False:
            keep = "manual"
        if keep not in KEEPS:
            raise ConfigError(f"{where}: keep must be one of {', '.join(KEEPS)}")
        lists = {}
        for k in ("local", "remote", "dynamic", "ssh_options"):
            v = d.get(k, [])
            if isinstance(v, str):
                v = [v]
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ConfigError(f"{where}: {k} must be a list of strings")
            lists[k] = v
        if not (lists["local"] or lists["remote"] or lists["dynamic"]):
            raise ConfigError(f"{where}: give at least one of local, remote, dynamic")
        vars_ = d.get("vars", {})
        if not isinstance(vars_, dict):
            raise ConfigError(f"{where}: vars must be a table of expressions")
        vars_ = {k: str(v) for k, v in vars_.items()}
        for k, v in vars_.items():
            if not k.isidentifier():
                raise ConfigError(f"{where}: bad var name {k!r}")
            check_expr(v, f"{where} vars.{k}")
        reclaim = d.get("reclaim", settings.reclaim)
        if not isinstance(reclaim, bool):
            raise ConfigError(f"{where}: reclaim must be true or false")
        alias = None
        if "alias" in d:
            if not isinstance(d["alias"], dict):
                raise ConfigError(f"{where}: alias must be a table")
            alias = Alias.from_dict(d["alias"], f"{where} alias", bool(lists["remote"]))
        return cls(name, Selector.parse(d["from"], f"{where} from"), Selector.parse(d["to"], f"{where} to"),
                   keep, str(d.get("description", "")), lists["local"], lists["remote"], lists["dynamic"],
                   vars_, reclaim, lists["ssh_options"], alias)  # fmt: skip


@dataclass
class Link:
    """One tunnel rule between two hosts: one ssh process, run on ``src``."""

    tunnel: Tunnel
    src: Host
    dst: Host
    forwards: list[tuple[str, str]]  # (kind, expanded spec)
    names: dict

    @property
    def name(self) -> str:
        return f"{self.tunnel.name}.{self.dst.name}"

    @property
    def unit(self) -> str:
        return f"ssh-tun-{self.name}.service"

    @property
    def keep(self) -> str:
        return self.tunnel.keep

    def forward_args(self) -> list[str]:
        flags = dict(KINDS)
        return [a for kind, spec in self.forwards for a in (flags[kind], spec)]

    def listeners(self) -> list[tuple[str, str]]:
        """(host name, tcp:PORT|unix:PATH) for each listening socket this link opens."""
        out = []
        for kind, spec in self.forwards:
            host = self.dst.name if kind == "remote" else self.src.name
            out.append((host, listener(kind, spec, f"[tunnels.{self.tunnel.name}]")))
        return out

    def remote_ports(self) -> list[int]:
        return [int(lis[4:]) for kind, spec in self.forwards if kind == "remote"
                for lis in [listener(kind, spec, "")] if lis.startswith("tcp:")]  # fmt: skip

    def digest(self) -> str:
        t = self.tunnel
        text = repr((self.forwards, self.dst.ssh, t.ssh_options, t.reclaim, t.keep))
        return hashlib.sha256(text.encode()).hexdigest()[:12]

    def alias_block(self) -> tuple[str, str] | None:
        """(host the alias lives on, ssh config text)."""
        a = self.tunnel.alias
        if a is None:
            return None
        where = f"[tunnels.{self.tunnel.name}] alias"
        name = expand(a.name, self.names, where)
        port = expand(a.port, self.names, where)
        lines = [f"Host {name}", "    HostName localhost", f"    Port {port}", f"    HostKeyAlias {name}",
                 "    ProxyJump none"]  # fmt: skip
        if a.user:
            lines.append(f"    User {expand(a.user, self.names, where)}")
        lines += [f"    {k} {expand(v, self.names, where)}" for k, v in a.options.items()]
        return (self.dst.name if a.on == "to" else self.src.name), "\n".join(lines)


@dataclass
class Config:
    path: Path
    settings: Settings
    hosts: dict[str, Host]
    tunnels: dict[str, Tunnel]

    def host(self, name: str | None = None) -> Host:
        """A host by name or alias, by default this one.  Undeclared hosts have no tags."""
        name = name or local_hostname()
        if name in self.hosts:
            return self.hosts[name]
        for h in self.hosts.values():
            if name in h.aliases:
                return h
        return Host(name, declared=False)

    def links(self, src: Host, tunnel: str | None = None) -> list[Link]:
        """The links ``src`` runs, in config order."""
        out = []
        for t in self.tunnels.values():
            if tunnel and t.name != tunnel or not t.src.matches(src):
                continue
            for dst in self.hosts.values():
                if dst.name != src.name and t.dst.matches(dst):
                    out.append(self._link(t, src, dst))
        return out

    def all_links(self) -> list[Link]:
        return [lk for h in self.hosts.values() for lk in self.links(h)]

    def link(self, name: str, src: Host) -> Link:
        for lk in self.links(src):
            if lk.name == name:
                return lk
        raise KeyError(name)

    def select(self, names: list[str], src: Host) -> list[Link]:
        """Links named ``TUNNEL`` (all its links) or ``TUNNEL.HOST``."""
        links = self.links(src)
        out = []
        for n in names:
            hit = [lk for lk in links if n in (lk.name, lk.tunnel.name)]
            if not hit:
                if n.split(".")[0] in self.tunnels:
                    raise ConfigError(f"tunnel {n} has no link from {src.name}")
                raise ConfigError(f"no tunnel {n!r}; see `ssh-tun ls`")
            out += [lk for lk in hit if lk not in out]
        return out

    def _link(self, t: Tunnel, src: Host, dst: Host) -> Link:
        where = f"[tunnels.{t.name}] from {src.name} to {dst.name}"
        names: dict = {"from": src.name, "to": dst.name, "from_id": src.id, "to_id": dst.id}
        for k, expr in t.vars.items():
            names[k] = evaluate(expr, names, f"{where}: vars.{k}")
        forwards = []
        for kind, _ in KINDS:
            for spec in getattr(t, kind):
                s = expand(spec, names, where)
                listener(kind, s, where)
                forwards.append((kind, s))
        return Link(t, src, dst, forwards, names)

    def collisions(self) -> list[str]:
        """Two links that would listen on the same port or socket of one host."""
        seen: dict[tuple[str, str], str] = {}
        out = []
        for lk in self.all_links():
            for key in lk.listeners():
                who = f"{lk.name} (from {lk.src.name})"
                if key in seen and seen[key] != who:
                    out.append(f"{key[0]}: {key[1]} is opened by both {seen[key]} and {who}")
                seen.setdefault(key, who)
        return out

    def aliases_on(self, host: Host) -> list[str]:
        """The ssh Host blocks for tunnels that land on ``host``."""
        blocks, names = [], set()
        candidates = [lk for h in self.hosts.values() if h.name != host.name for lk in self.links(h)]
        candidates += self.links(host)
        for lk in candidates:
            got = lk.alias_block()
            if got and got[0] == host.name:
                name = got[1].split("\n", 1)[0]
                if name not in names:
                    names.add(name)
                    blocks.append(f"# from tunnel {lk.tunnel.name}, {lk.src.name} -> {lk.dst.name}\n{got[1]}")
        return blocks


def parse(text: str, path: Path) -> Config:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from None
    if unknown := set(data) - {"settings", "hosts", "tunnels"}:
        raise ConfigError(f"{path}: unknown top-level keys {sorted(unknown)}")
    settings = Settings.from_dict(data.get("settings", {}))
    hosts = {}
    for name, d in data.get("hosts", {}).items():
        where = f"[hosts.{name}]"
        if not NAME_RE.match(name):
            raise ConfigError(f"{where}: names may only use letters, digits, - and _")
        if not isinstance(d, dict) or (unknown := set(d) - {"tags", "id", "ssh", "aliases"}):
            raise ConfigError(f"{where}: unknown keys {sorted(unknown) if isinstance(d, dict) else d!r}")
        tags, aliases = d.get("tags", []), d.get("aliases", [])
        for k, v in (("tags", tags), ("aliases", aliases)):
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ConfigError(f"{where}: {k} must be a list of strings")
        if bad := [t for t in tags if not NAME_RE.match(t) or t in ("any",)]:
            raise ConfigError(f"{where}: bad tags {bad}")
        hid = d.get("id")
        if hid is not None and (not isinstance(hid, int) or isinstance(hid, bool)):
            raise ConfigError(f"{where}: id must be an integer")
        hosts[name] = Host(name, list(tags), hid, str(d.get("ssh", "")), list(aliases))
    tunnels = {name: Tunnel.from_dict(name, d, settings) for name, d in data.get("tunnels", {}).items()}
    cfg = Config(path, settings, hosts, tunnels)
    cfg.all_links()  # every rule must resolve for every declared host
    return cfg


def load(path: Path | None = None) -> Config:
    path = path or config_path()
    try:
        text = path.read_text()
    except FileNotFoundError:
        text = ""
    except OSError as e:
        raise ConfigError(f"{path}: {e}") from None
    return parse(text, path)
