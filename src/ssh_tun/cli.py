"""The ``ssh-tun`` command line."""

from __future__ import annotations

import json
import logging
import os
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

import click

from ssh_tun import __version__, edit, ssh, units, viz
from ssh_tun import config as config_mod
from ssh_tun.config import KEEPS, Config, ConfigError, Host, Link
from ssh_tun.supervise import Supervisor, dur, read_state

log = logging.getLogger(__name__)
LEVELS = ("debug", "info", "warning", "error", "critical")


class Ctx:
    def __init__(self, cfg_path: Path | None, host: str | None):
        self.cfg_path = cfg_path
        self.host_name = host
        self._cfg: Config | None = None
        self.sysctl = units.Systemctl()

    @property
    def path(self) -> Path:
        return self.cfg_path or config_mod.config_path()

    @property
    def cfg(self) -> Config:
        if self._cfg is None:
            try:
                self._cfg = config_mod.load(self.path)
            except ConfigError as e:
                raise click.ClickException(str(e)) from None
        return self._cfg

    @property
    def host(self) -> Host:
        return self.cfg.host(self.host_name)

    def argv0(self) -> list[str]:
        return [sys.executable, "-m", "ssh_tun"]

    def select(self, names: tuple[str, ...]) -> list[Link]:
        try:
            return self.cfg.select(list(names), self.host)
        except ConfigError as e:
            raise click.ClickException(str(e)) from None

    def sync(self, quiet: bool = False) -> None:
        for change in units.sync(self.cfg, self.host, self.sysctl, self.argv0()):
            log.info("%s", change)
            if not quiet:
                click.echo(str(change))

    def warn_clashes(self) -> None:
        for msg in self.cfg.collisions():
            click.echo(f"warning: {msg}", err=True)

    def edited(self, doc, no_sync: bool) -> None:
        try:
            self._cfg = edit.save(self.path, doc)
        except ConfigError as e:
            raise click.ClickException(f"not saved: {e}") from None
        click.echo(f"saved {self.path}")
        self.warn_clashes()
        if not no_sync:
            self.sync()


pass_ctx = click.make_pass_decorator(Ctx)


def _setup_logging(level: str) -> None:
    fmt = "%(levelname)s %(name)s: %(message)s" if os.environ.get("JOURNAL_STREAM") else \
        "%(asctime)s ssh-tun[%(process)d] %(levelname)s %(name)s: %(message)s"  # fmt: skip
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(fmt))
    root = logging.getLogger("ssh_tun")
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    root.propagate = False


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__)
@click.option("-c", "--config", "cfg_path", type=click.Path(path_type=Path), envvar="SSH_TUN_CONFIG",
              help="Config file [default: ~/.config/ssh-tun/config.toml].")
@click.option("--host", envvar="SSH_TUN_HOST", help="Act as this host [default: short hostname].")
@click.option("-l", "--log-level", type=click.Choice(LEVELS, case_sensitive=False), default="warning",
              envvar="SSH_TUN_LOG_LEVEL", show_default=True, help="Logging to stderr (the journal, under systemd).")
@click.pass_context
def cli(ctx: click.Context, cfg_path: Path | None, host: str | None, log_level: str) -> None:
    """Persistent ssh tunnels, from one config file shared by all your hosts.

    Each host runs the tunnels whose `from` matches it, one ssh process per
    tunnel and destination (a "link", named TUNNEL.HOST), under a systemd
    user unit.  Failed connections are retried slowly: see `ssh-tun run -h`.
    """
    _setup_logging(log_level)
    ctx.obj = Ctx(cfg_path, host)


# ---- looking ---------------------------------------------------------------------


def _state(st: dict, link: Link) -> str:
    load, active = st.get("LoadState", ""), st.get("ActiveState", "")
    if load == "not-found" or not st:
        return "not synced"
    if active not in units.ACTIVE:
        return "failed" if active == "failed" else "down"
    s = read_state(link.name)
    now = time.time()
    match s.get("state"):
        case "up":
            return f"up {dur(now - s.get('since', now))}"
        case "connecting":
            return "connecting"
        case "backoff":
            return f"retry in {dur(max(0, s.get('retry_at', now) - now))}: {s.get('detail', '')}"
        case "waiting":
            return "waiting to connect"
    return active


@cli.command("ls")
@click.option("-a", "--all", "every", is_flag=True, help="Links of every host, not just this one.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable.")
@pass_ctx
def ls_cmd(c: Ctx, every: bool, as_json: bool) -> None:
    """List tunnels: this host's links and their state."""
    cfg, here = c.cfg, c.host
    links = cfg.all_links() if every else cfg.links(here)
    mine = [lk for lk in links if lk.src.name == here.name]
    states = c.sysctl.show([lk.unit for lk in mine], ("LoadState", "ActiveState", "UnitFileState", "MainPID"))
    rows = []
    for lk in links:
        state = _state(states.get(lk.unit, {}), lk) if lk.src.name == here.name else ""
        rows.append({"link": lk.name, "from": lk.src.name, "to": lk.dst.name, "keep": lk.keep, "state": state,
                     "forwards": " ".join(lk.forward_args())})  # fmt: skip
    if as_json:
        click.echo(json.dumps(rows, indent=2))
        return
    if not rows:
        what = "any host" if every else f"{here.name}" + ("" if here.declared else " (not in [hosts])")
        click.echo(f"no tunnels from {what}; see `ssh-tun add -h`")
        return
    cols = (["from"] if every else []) + ["link", "keep", "state", "forwards"]
    width = {k: max(len(k), *(len(r[k]) for r in rows)) for k in cols}
    width["state"] = min(width["state"], 40)
    click.echo("  ".join(k.upper().ljust(width[k]) for k in cols).rstrip())
    for r in rows:
        cells = [(r[k] if k != "state" or len(r[k]) <= 40 else r[k][:39] + "…").ljust(width[k]) for k in cols]
        click.echo("  ".join(cells).rstrip())
    c.warn_clashes()


@cli.command()
@click.argument("names", nargs=-1)
@click.option("-r", "--remote", is_flag=True, help="Also look on the far side (one ssh login per host).")
@pass_ctx
def ports(c: Ctx, names: tuple[str, ...], remote: bool) -> None:
    """Which of the links' ports are in use, here and (-r) on the far side.

    "yours" is the best an unprivileged user can tell: ssh hides its open
    files even from you, so `ss -p` can't say which process holds a port.
    `sudo ss -ltnp 'sport = :PORT'` can.
    """
    cfg, here = c.cfg, c.host
    links = c.select(names) if names else cfg.links(here)
    claims: dict[tuple[str, str], list[str]] = {}
    for lk in cfg.all_links():
        for key in lk.listeners():
            claims.setdefault(key, []).append(lk.name if lk.src.name == here.name else f"{lk.name}@{lk.src.name}")
    sides: dict[str, tuple[int | None, dict] | str] = {here.name: (os.getuid(), ssh.local_listeners())}
    if remote:
        for dst in {lk.dst.name: lk.dst for lk in links}.values():
            try:
                sides[dst.name] = ssh.remote_listeners(dst, cfg.settings)
            except RuntimeError as e:
                sides[dst.name] = f"couldn't look: {e}"
    rows = []
    for lk in links:
        for host_name, lis in lk.listeners():
            if not lis.startswith("tcp:"):
                continue
            port = int(lis[4:])
            side = sides.get(host_name)
            if side is None:
                state = "(use -r to look)"
            elif isinstance(side, str):
                state = side
            else:
                state = ssh.describe(side[1].get(port, []), side[0])
            others = [n for n in claims.get((host_name, lis), []) if n != lk.name]
            if others:
                state += f"; CLASH: also wanted by {', '.join(others)}"
            rows.append((lk.name, host_name, str(port), state))
    if not rows:
        click.echo("no ports")
        return
    head = ("LINK", "ON", "PORT", "STATE")
    w = [max(len(r[i]) for r in [head, *rows]) for i in range(3)]
    for r in [head, *rows]:
        click.echo(f"{r[0]:{w[0]}}  {r[1]:{w[1]}}  {r[2]:>{w[2]}}  {r[3]}")


@cli.command()
@click.argument("names", nargs=-1, required=True)
@pass_ctx
def show(c: Ctx, names: tuple[str, ...]) -> None:
    """Show tunnels or links in detail: forwards, the ssh command, unit and state."""
    links = c.select(names)
    states = c.sysctl.show([lk.unit for lk in links], ("LoadState", "ActiveState", "UnitFileState", "MainPID"))
    for lk in links:
        st = states.get(lk.unit, {})
        t = lk.tunnel
        click.echo(f"{lk.name}: {lk.src.name} -> {lk.dst.name} ({lk.dst.ssh})")
        if t.description:
            click.echo(f"  {t.description}")
        click.echo(f"  keep:   {lk.keep}")
        click.echo(f"  state:  {_state(st, lk)}")
        click.echo(f"  unit:   {lk.unit} ({st.get('UnitFileState') or 'not synced'})")
        for kind, spec in lk.forwards:
            click.echo(f"  {kind + ':':8}{spec}")
        click.echo(f"  ssh:    {shlex.join(ssh.tunnel_argv(lk, c.cfg.settings))}")
        if blk := lk.alias_block():
            click.echo(f"  alias on {blk[0]}:\n" + "\n".join("    " + ln for ln in blk[1].splitlines()))


@cli.command()
@pass_ctx
def hosts(c: Ctx) -> None:
    """List declared hosts, their tags and ids."""
    here = c.host
    if not c.cfg.hosts:
        click.echo("no hosts; add them with `ssh-tun host NAME -t TAG ...`")
    for h in c.cfg.hosts.values():
        mark = "*" if h.name == here.name else " "
        extra = f" id={h.id}" if h.id is not None else ""
        extra += f" ssh={h.ssh}" if h.ssh != h.name else ""
        click.echo(f"{mark} {h.name:14} {','.join(h.tags):24}{extra}")
    if not here.declared:
        click.echo(f"(this host, {here.name}, isn't declared: it matches tunnels only by name or *)")


@cli.command()
@click.argument("tunnels", nargs=-1)
@click.option("-o", "--output", type=click.Path(path_type=Path),
              help="Write a .png, .pdf, .svg or .dot file [default: DOT on stdout].")
@click.option("-T", "--format", "fmt", type=click.Choice(viz.FORMATS), help="Format, if not the file's suffix.")
@click.option("-g", "--group", "groups", multiple=True, metavar="TAG[,TAG]",
              help="Box hosts with these tags together, e.g. -g home,work.")
@click.option("--all-hosts", is_flag=True, help="Also show hosts no tunnel touches.")
@click.option("--labels", is_flag=True, help="Label each arrow with its tunnel and -L/-R.")
@pass_ctx
def viz_cmd(c: Ctx, tunnels: tuple[str, ...], output: Path | None, fmt: str | None, groups, all_hosts: bool,
            labels: bool) -> None:
    """Draw the configured tunnels of every host (needs GraphViz's `dot`).

    Hosts are boxes listing their ports; arrows go from where a forward
    listens to the service it leads to, one color per tunnel.  Name
    TUNNELS to draw only those.

    \b
    ssh-tun viz -o tunnels.pdf -g home,work
    """
    for t in tunnels:
        if t not in c.cfg.tunnels:
            raise click.ClickException(f"no tunnel {t!r}")
    tags = [t.strip() for g in groups for t in g.split(",") if t.strip()]
    dot = viz.to_dot(c.cfg, list(tunnels), tags, all_hosts, labels)
    if output is None and fmt in (None, "dot"):
        click.echo(dot, nl=False)
        return
    if output is None:
        raise click.UsageError("-T png/pdf/svg needs -o FILE")
    try:
        viz.render(dot, output, fmt)
    except (ValueError, RuntimeError) as e:
        raise click.ClickException(str(e)) from None
    click.echo(f"wrote {output}")


@cli.command("ssh-config")
@pass_ctx
def ssh_config(c: Ctx) -> None:
    """Print the ssh Host aliases for tunnels landing on this host."""
    blocks = c.cfg.aliases_on(c.host)
    click.echo("\n\n".join(blocks) if blocks else f"# no aliases land on {c.host.name}")


# ---- changing the config -------------------------------------------------------------


def _vars(values: tuple[str, ...]) -> dict:
    out = {}
    for v in values:
        k, sep, expr = v.partition("=")
        if not sep:
            raise click.BadParameter(f"{v!r}: want NAME=EXPR", param_hint="--var")
        out[k.strip()] = expr.strip()
    return out


@cli.command()
@click.argument("name")
@click.option("-f", "--from", "src", required=True, help='Hosts that run it: names and tags, e.g. "home+seat".')
@click.option("-t", "--to", "dst", required=True, help="Hosts it connects to, same syntax.")
@click.option("-L", "--local", multiple=True, help="Forward as for ssh -L (repeatable); {placeholders} allowed.")
@click.option("-R", "--remote", multiple=True, help="Forward as for ssh -R (repeatable).")
@click.option("-D", "--dynamic", multiple=True, help="SOCKS forward as for ssh -D (repeatable).")
@click.option("-k", "--keep", type=click.Choice(KEEPS), default="manual", show_default=True,
              help="always: up from login/boot; session: with your graphical session; manual: `ssh-tun up`.")
@click.option("--var", "vars_", multiple=True, metavar="NAME=EXPR", help='e.g. "port=22000 + 10*to_id + from_id".')
@click.option("-d", "--description", default="")
@click.option("--replace", is_flag=True, help="Replace an existing tunnel of this name.")
@click.option("--no-sync", is_flag=True, help="Only edit the config.")
@pass_ctx
def add(c: Ctx, name, src, dst, local, remote, dynamic, keep, vars_, description, replace, no_sync) -> None:
    """Add a tunnel rule to the config (and apply it here).

    \b
    ssh-tun add gitea-home -f haiku -t work+desktop -R 2222:localhost:22 -k always
    ssh-tun add mail -f seat -t hierocles -L 1993:localhost:993 -L 1143:localhost:143
    """
    doc = edit.load_doc(c.path)
    try:
        edit.set_tunnel(doc, name, {"description": description, "from": src, "to": dst, "keep": keep,
                                    "vars": _vars(vars_), "local": list(local), "remote": list(remote),
                                    "dynamic": list(dynamic)}, replace)  # fmt: skip
    except ConfigError as e:
        raise click.ClickException(str(e)) from None
    c.edited(doc, no_sync)


@cli.command()
@click.argument("names", nargs=-1, required=True)
@click.option("--no-sync", is_flag=True, help="Only edit the config.")
@pass_ctx
def rm(c: Ctx, names: tuple[str, ...], no_sync: bool) -> None:
    """Remove tunnel rules from the config (and stop their links here)."""
    doc = edit.load_doc(c.path)
    try:
        for n in names:
            edit.remove_tunnel(doc, n)
    except ConfigError as e:
        raise click.ClickException(str(e)) from None
    c.edited(doc, no_sync)


@cli.command()
@click.argument("name")
@click.option("-t", "--tag", "add_tags", multiple=True, help="Add a tag (repeatable).")
@click.option("-u", "--untag", multiple=True, help="Remove a tag (repeatable).")
@click.option("--tags", help="Set all tags, comma separated.")
@click.option("--id", "id_", type=int, help="Number for port arithmetic (from_id, to_id).")
@click.option("--no-id", is_flag=True, help="Remove the id.")
@click.option("--ssh", "dest", help="ssh destination for tunnels to it [default: NAME].")
@click.option("--rm", "remove", is_flag=True, help="Remove the host.")
@click.option("--no-sync", is_flag=True, help="Only edit the config.")
@pass_ctx
def host(c: Ctx, name, add_tags, untag, tags, id_, no_id, dest, remove, no_sync) -> None:
    """Add, change or remove a host and its tags.

    \b
    ssh-tun host haiku --tags home,desktop,seat --id 1
    ssh-tun host wcgpu0 -t gpu
    """
    doc = edit.load_doc(c.path)
    try:
        if remove:
            edit.remove_host(doc, name)
        else:
            edit.set_host(doc, name, tags=[t.strip() for t in tags.split(",") if t.strip()] if tags is not None
                          else None, add=add_tags, remove=untag, id=id_, clear_id=no_id, ssh=dest)  # fmt: skip
    except ConfigError as e:
        raise click.ClickException(str(e)) from None
    c.edited(doc, no_sync)


@cli.command("edit")
@click.option("--no-sync", is_flag=True)
@pass_ctx
def edit_cmd(c: Ctx, no_sync: bool) -> None:
    """Edit the config in $EDITOR, check it, and apply it here."""
    click.edit(filename=str(c.path))
    try:
        c._cfg = config_mod.load(c.path)
    except ConfigError as e:
        raise click.ClickException(f"{e}\n(the file is saved; fix it with `ssh-tun edit`)") from None
    c.warn_clashes()
    if not no_sync:
        c.sync()


# ---- systemd -----------------------------------------------------------------------------


@cli.command()
@click.option("-n", "--dry-run", is_flag=True, help="Show what would change.")
@pass_ctx
def sync(c: Ctx, dry_run: bool) -> None:
    """Make this host's systemd units (and ssh aliases) match the config.

    Adds, rewrites and removes units; enables `always` and `session` links;
    starts newly added `always` links and restarts running links whose
    settings changed.  Links you stopped with `down` stay down.  With
    `ssh-tun install`, this runs whenever the config file changes.
    """
    for p in c.cfg.collisions():
        click.echo(f"warning: {p}", err=True)
    changes = units.sync(c.cfg, c.host, c.sysctl, c.argv0(), dry_run)
    for change in changes:
        log.info("%s", change)
        click.echo(("would be " if dry_run else "") + str(change))
    if not changes:
        click.echo("in sync")


@cli.command()
@pass_ctx
def install(c: Ctx) -> None:
    """Watch the config (a systemd path unit runs `sync` on each change), and sync now."""
    for change in units.install(c.cfg, c.host, c.sysctl, c.argv0()):
        click.echo(str(change))
    _linger_note()


@cli.command()
@pass_ctx
def uninstall(c: Ctx) -> None:
    """Stop and remove every unit ssh-tun made here, and its ssh aliases file."""
    for change in units.uninstall(c.cfg, c.sysctl):
        click.echo(str(change))


def _linger_note() -> None:
    user = os.environ.get("USER", "")
    try:
        r = subprocess.run(["loginctl", "show-user", user, "-p", "Linger", "--value"], capture_output=True,
                           text=True, timeout=10)  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return
    if r.stdout.strip() == "no":
        click.echo("note: `always` links start at login; `loginctl enable-linger` starts them at boot")


@cli.command()
@click.argument("names", nargs=-1)
@pass_ctx
def up(c: Ctx, names: tuple[str, ...]) -> None:
    """Start links, or make running ones retry now.  No NAMES: every `always` link.

    NAME is a tunnel (all its links from here) or a link, TUNNEL.HOST.
    """
    links = c.select(names) if names else [lk for lk in c.cfg.links(c.host) if lk.keep == "always"]
    if not links:
        raise click.ClickException("nothing to start: name a tunnel (see `ssh-tun ls`)")
    c.sync(quiet=True)
    states = c.sysctl.show([lk.unit for lk in links])
    for lk in links:
        st = states.get(lk.unit, {})
        pid = int(st.get("MainPID") or 0)
        if st.get("ActiveState") in units.ACTIVE and pid:
            os.kill(pid, signal.SIGUSR1)
            click.echo(f"{lk.name}: running; asked it to retry now")
        else:
            c.sysctl.run("start", lk.unit)
            click.echo(f"{lk.name}: started")


@cli.command()
@click.argument("names", nargs=-1)
@click.option("-a", "--all", "every", is_flag=True, help="Every link of this host.")
@pass_ctx
def down(c: Ctx, names: tuple[str, ...], every: bool) -> None:
    """Stop links.  `always` links start again at next login (or boot, with linger)."""
    if not names and not every:
        raise click.UsageError("name tunnels or links, or give --all")
    links = c.select(names) if names else c.cfg.links(c.host)
    for lk in links:
        c.sysctl.run("stop", lk.unit)
        click.echo(f"{lk.name}: stopped")


@cli.command()
@click.argument("names", nargs=-1)
@click.option("-f", "--follow", is_flag=True)
@click.option("-n", "--lines", type=int, default=50, show_default=True)
@pass_ctx
def logs(c: Ctx, names: tuple[str, ...], follow: bool, lines: int) -> None:
    """Show links' journal (no NAMES: every ssh-tun unit)."""
    argv = ["journalctl", "--user", "-n", str(lines), "-o", "short-iso"]
    if names:
        for lk in c.select(names):
            argv += ["-u", lk.unit]
    else:
        argv += ["-u", "ssh-tun-*"]
    if follow:
        argv.append("-f")
    os.execvp(argv[0], argv)


@cli.command()
@click.argument("link")
@pass_ctx
def run(c: Ctx, link: str) -> None:
    """Keep LINK up in the foreground (systemd units run this).

    \b
    After a failure it waits backoff_min (10s), doubling each time up to
    backoff_max (15m); a connection that lasted stable_after (60s) resets
    that.  All attempts on this host, by every link, are also spaced at
    least attempt_gap (5s) apart.  Nothing can make it retry faster than
    every 5s.  SIGUSR1 (`ssh-tun up LINK`) retries now.
    """
    try:
        c.cfg.link(link, c.host)
    except KeyError:
        raise click.ClickException(f"no link {link!r} from {c.host.name}; see `ssh-tun ls`") from None
    sys.exit(Supervisor(link, c.cfg_path, c.host_name).run())


@cli.command()
@pass_ctx
def check(c: Ctx) -> None:
    """Check the config and this host's setup."""
    cfg, here = c.cfg, c.host
    bad = 0

    def say(ok: bool | None, msg: str) -> None:
        nonlocal bad
        bad += ok is False
        click.echo(f"{'ok  ' if ok else 'warn' if ok is None else 'FAIL'}  {msg}")

    say(True, f"config {cfg.path}: {len(cfg.hosts)} hosts, {len(cfg.tunnels)} tunnels")
    say(here.declared or None, f"this host is {here.name}" + ("" if here.declared else ", not declared in [hosts]"))
    clashes = cfg.collisions()
    say(not clashes, "no two links listen on the same port of a host" if not clashes else "; ".join(clashes))
    v = ssh.version(cfg.settings.ssh)
    say(v >= (9, 4) or None, f"OpenSSH {v[0]}.{v[1]}" + ("" if v >= (9, 4) else
        " (before 9.4: no -P tag, so `Match tagged ssh-tun*` won't apply)"))  # fmt: skip
    for lk in cfg.links(here):
        extra = ssh.config_forwards(cfg.settings, lk.dst, f"ssh-tun-{lk.tunnel.name}")
        say(not extra, f"{lk.name}: " + ("ssh config adds no forwards of its own" if not extra else
            "your ssh config adds forwards to it, which can make it fail: " + "; ".join(extra)))  # fmt: skip
    pending = units.sync(cfg, here, c.sysctl, c.argv0(), dry_run=True)
    counts: dict[str, set] = {}
    for ch in pending:
        counts.setdefault(ch.action, set()).add(ch.unit)
    say(not pending or None, "units match the config" if not pending else "units differ from the config ("
        + ", ".join(f"{len(u)} {a}" for a, u in counts.items()) + "): run `ssh-tun sync -n`, then `ssh-tun sync`")
    watching = c.sysctl.is_active("ssh-tun-sync.path")
    say(watching or None, "config changes are applied automatically" if watching else
        "config changes aren't applied automatically: run `ssh-tun install`")  # fmt: skip
    for block in cfg.aliases_on(here):
        alias = block.splitlines()[1].split()[1]
        try:
            out = subprocess.run([cfg.settings.ssh, "-G", alias], capture_output=True, text=True, timeout=20).stdout
        except (OSError, subprocess.TimeoutExpired):
            out = ""
        ok = "hostname localhost" in out.splitlines()
        say(ok or None, f"ssh {alias} uses the tunnel" if ok else
            f"ssh {alias} doesn't use the tunnel: add `Include {cfg.settings.ssh_include}` to ~/.ssh/config")
    if bad:
        sys.exit(1)


def main() -> None:
    cli(prog_name="ssh-tun")
