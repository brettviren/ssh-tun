# ssh-tun

A command line persistent ssh tunnel manager.

- Define your hosts and group them with tags.
- Define rules for tunnels in terms of hosts or tags.
- Gently retry connections with back-off on failure.
- Integrate with systemd for persistency.
- A single configuration file can be shared between hosts and separate from `~/.ssh/config/`.
- Share single command across hosts, updates are noticed.

## Install

```sh
                                              # on each host
uv tool install git+https://github.com/brettviren/ssh-tun 

ssh-tun install                               # watch the config, start what's due
loginctl enable-linger                        # optional: `always` tunnels from boot, not login
```

The tunnels need ssh to log in without a prompt, using an agent, a key
without a passphrase, or Kerberos. They run with `BatchMode=yes`, so a
missing credential fails and the tunnel backs off. It doesn't hang.

## Config

Use CLI or edit config file which defaults to `~/.config/ssh-tun/config.toml` or
set with `-c` or `$SSH_TUN_CONFIG`.  `examples/config.toml` provides a commented
example.

```toml
[hosts.haiku]
tags = ["home", "desktop", "seat"]
id = 1                          # optional: a number for port arithmetic

[hosts.wcgpu0]
tags = ["work", "desktop"]
id = 1
# ssh = "wcgpu0.example.org"    # destination for tunnels to it; default: the name

[tunnels.syncthing]
from = "home+seat"              # runs on each host tagged home and seat ...
to = "work+desktop"             # ... with one ssh to each work desktop
keep = "always"
vars = { port = "22000 + 10*to_id + from_id" }
local = ["{port}:localhost:22000"]     # as ssh -L, listening on the `from` host
remote = ["{port}:localhost:22000"]    # as ssh -R, listening on the `to` host
# dynamic = ["1080"]                   # as ssh -D

[tunnels.gitea-home]
from = "haiku"
to = "work+desktop"
keep = "always"
remote = ["2222:localhost:22"]
alias = { name = "gitea-home", port = 2222 }   # `ssh gitea-home` on the work desktops
```

**Selectors** (`from`, `to`) match host names and tags. `a+b` means both,
`!a` means not, a comma (or a list) means either, and `*` means every
declared host. A host never tunnels to itself.

**Links.** A rule plus one destination makes a link, named `TUNNEL.HOST`
(e.g. `syncthing.wcgpu0`). Each link is one ssh process and one unit,
`ssh-tun-syncthing.wcgpu0.service`.

**`{...}` in forwards** is integer arithmetic (`+ - * // %`) over `from_id`,
`to_id` and the rule's `vars`. `{from}` and `{to}` give the host names. This
allocates ports for a network of pairs: in the example, every pair gets its
own port, the same at both ends.

**`keep`**:

- `always`: enabled, so it starts at login (at boot with linger).
- `session`: starts with `graphical-session.target`, if your session starts
  that target. Many window managers don't.
- `manual`: runs only between `ssh-tun up` and `ssh-tun down`.

In every mode, a link that is up gets reconnected after failures.

**`alias`** writes an ssh `Host` block on the hosts where the tunnel lands,
into `~/.ssh/config.ssh-tun`. That file is generated per host, so keep it out
of vcsh. Add `Include config.ssh-tun` to `~/.ssh/config` above your other
`Host` and `Match` blocks. A missing include file is ignored, so the same
`~/.ssh/config` works on every host.

**`[settings]`** holds the backoff timings, ssh keepalives, extra
`ssh_options`, `ssh_include` and `reclaim`; they are listed in the example.
`backoff_min`, `backoff_max` and `attempt_gap` can't go below 5 seconds.

## Commands

```
ssh-tun ls [-a]            this host's links and their state (-a: every host's links, with ports)
ssh-tun show NAME          forwards, the exact ssh command, unit, state
ssh-tun up [NAME...]       start links, or make a running one retry now (no NAME: all `always`)
ssh-tun down NAME... | -a  stop links
ssh-tun logs [NAME] [-f]   their journal
ssh-tun add NAME -f SEL -t SEL [-L|-R|-D SPEC]... [-k KEEP] [--var N=EXPR]
ssh-tun rm NAME
ssh-tun host NAME [-t TAG] [-u TAG] [--tags A,B] [--id N] [--ssh DEST] [--rm]
ssh-tun hosts
ssh-tun edit               $EDITOR, then check and sync
ssh-tun sync [-n]          make this host's units match the config
ssh-tun check              config, port clashes, stray forwards in your ssh config, setup
ssh-tun ports [NAME] [-r]  whether the links' ports are in use, here and (-r) on the far side
ssh-tun viz [-o FILE]      draw every host's tunnels (.png, .pdf, .svg; DOT on stdout)
ssh-tun install|uninstall
ssh-tun run LINK           the supervisor the units run; usable by hand or under supervisord
ssh-tun ssh-config         the aliases that land on this host
```

`NAME` is a tunnel (all of its links from this host) or a single link.
`--host H` makes ssh-tun act as host `H`, which is useful for looking at
another host's tunnels: `ssh-tun --host hokum ls`.

## What `sync` does

It compares the config with the `ssh-tun-*` units in
`~/.local/share/systemd/user/`. It only touches units that carry its header.
That directory is on systemd's search path and, unlike
`~/.config/systemd/user`, is usually not under version control.

- **New link:** writes the unit, enables it unless it's `manual`, and starts
  it if it's `always`.
- **Changed forwards only:** rewrites the unit and, if it is running,
  reloads it. `ssh-tun run` then adds and cancels the forwards on the live
  connection (`ssh -O forward` / `-O cancel` on a control socket of its own,
  never shared with your sessions), so the link's other connections carry
  on. If ssh refuses one (say its port is taken), it reconnects at once.
- **Any other change** (destination, ssh options or `keep`): rewrites the
  unit and restarts it if it was running.
- **Removed link:** stops, disables and deletes the unit.
- **Links you stopped with `down`** stay down until `up`, the next login, or
  a change to that link.

## Drawing the tunnels

```sh
ssh-tun viz -o tunnels.pdf -g home,work     # needs GraphViz's `dot`
```

Each host is a box listing its ports:

- **White ports** are tunnel entrances, where a forward listens.
- **Blue ports** are the services forwards lead to. Well-known ports are
  named.
- **Red ports** are wanted by two links on the same host.

Each forward is an arrow from its entrance to its service, in the tunnel's
color. Solid arrows are `-L` and dashed ones are `-R`. ssh clients are
placed left of the hosts they connect to. Other options:

- `-g TAG,TAG` boxes hosts by tag.
- Naming tunnels draws only those.
- `--labels` writes the tunnel name on each arrow.
- In SVG, hovering over an arrow shows its forward.

## Reconnecting

`ssh-tun run LINK` runs `ssh -N` with `BatchMode`, `ExitOnForwardFailure`
and `ServerAliveInterval=30`. It turns off ControlMaster, so the tunnel
neither uses nor becomes a master for your interactive sessions. A dead
network shows up within about 90s, and a forward that can't listen makes
ssh exit. Either way ssh-tun backs off and retries.

Two failures get special handling:

- **A remote port still held.** If a connection drops without the far sshd
  noticing, that sshd keeps the remote port, and every new attempt fails
  with "remote port forwarding failed". With `reclaim = true` (the default),
  ssh-tun then logs in once more and kills your own sshd session processes
  without a tty (`sshd: you@notty`) that listen on those ports. It leaves
  anything else alone. Setting `ClientAliveInterval` in the far side's
  `sshd_config` also prevents this, if you can.
- **A local port in use.** ssh-tun names the process holding it. Often it's
  an interactive ssh session whose config still has the old `LocalForward`
  lines.

`ssh-tun up LINK` on a running link skips the remaining wait, but still goes
through the gate. Use it when you know the network is back.

## Moving forwards out of `~/.ssh/config`

ssh adds the forwards in your ssh config to every connection to that host,
including the tunnel's. `ssh-tun check` and the tunnel's log name any it
finds. Remove them, and keep things that aren't forwards
(`ServerAliveInterval`, `User`, `ProxyJump`). With OpenSSH 9.4 and later,
tunnels connect with the tag `ssh-tun-TUNNEL`, so `Match tagged ssh-tun*`
can give them settings of their own.

## Files

| path | what |
|------|------|
| `~/.config/ssh-tun/config.toml` | the shared config |
| `~/.local/share/systemd/user/ssh-tun-*.service` | one unit per link, and `ssh-tun-sync.{path,service}` |
| `~/.ssh/config.ssh-tun` | generated `Host` aliases for tunnels landing here |
| `$XDG_RUNTIME_DIR/ssh-tun/LINK.json` | a running link's state (up, retry time, last error) |
| `$XDG_RUNTIME_DIR/ssh-tun/gate` | time of the last connection attempt on this host |

## Later

The CLI is a thin layer over `ssh_tun.config` (rules → links), `units`
(sync) and `supervise` (the retry loop), so another front end, like a web or
tray UI, can use the same pieces. `ssh-tun ls --json` is there for scripts.
