"""The ssh command lines ssh-tun runs."""

from __future__ import annotations

import functools
import logging
import os
import re
import subprocess
from pathlib import Path

from ssh_tun.config import KINDS, Host, Link, Settings

log = logging.getLogger(__name__)


def env() -> dict[str, str]:
    """The environment for ssh-tun's ssh: never ask for anything through ssh-askpass.

    BatchMode=yes stops prompts from our ssh, but not from the one a ProxyJump
    starts, which would pop up ssh-askpass on your display at every retry
    (e.g. for a key's passphrase when the agent has no keys).  The jump ssh
    inherits this variable.
    """
    return {**os.environ, "SSH_ASKPASS_REQUIRE": "never"}


@functools.cache
def version(ssh: str = "ssh") -> tuple[int, int]:
    """OpenSSH's (major, minor), or (0, 0) if unknown."""
    try:
        out = subprocess.run([ssh, "-V"], capture_output=True, text=True, timeout=10).stderr
    except (OSError, subprocess.TimeoutExpired):
        return (0, 0)
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def tag_args(settings: Settings, tag: str) -> list[str]:
    """``-P TAG`` lets your ssh config ``Match tagged ssh-tun*``; it needs OpenSSH 9.4."""
    return ["-P", tag] if version(settings.ssh) >= (9, 4) else []


def base_argv(settings: Settings, extra: list[str] = (), control: Path | None = None) -> list[str]:
    """ssh with options for an unattended connection of its own.

    With ``control``, it is the master of a private control socket there,
    which only ssh-tun uses (to add and cancel forwards live).
    """
    opts = {
        "BatchMode": "yes",  # never prompt: fail, and back off
        "ConnectTimeout": settings.connect_timeout,
        "ServerAliveInterval": settings.alive_interval,
        "ServerAliveCountMax": settings.alive_count,
        "ControlMaster": "no",  # neither share nor become a master for your sessions
        "ControlPath": "none",
        "ForwardX11": "no",
        "ForwardAgent": "no",
        "PermitLocalCommand": "no",
        "LogLevel": "VERBOSE",  # "Authenticated to ..." tells us when it's up
    }
    if control:
        opts["ControlMaster"], opts["ControlPath"] = "yes", str(control)
        opts["ControlPersist"] = "no"  # stay in the foreground, whatever your ssh config persists
    argv = [settings.ssh]
    for k, v in opts.items():
        argv += ["-o", f"{k}={v}"]
    return argv + list(settings.ssh_options) + list(extra)


def tunnel_argv(link: Link, settings: Settings, control: Path | None = None, forwards: bool = True) -> list[str]:
    """The link's ssh command; ``forwards=False`` leaves them out (to see whether only they changed)."""
    argv = base_argv(settings, link.tunnel.ssh_options, control)
    argv[1:1] = ["-N", "-o", "ExitOnForwardFailure=yes", "-o", "StreamLocalBindUnlink=yes"]
    argv[1:1] = tag_args(settings, f"ssh-tun-{link.tunnel.name}")
    return argv + (link.forward_args() if forwards else []) + [link.dst.ssh]


def forward_op(settings: Settings, control: Path, dst: Host, op: str, kind: str, spec: str) -> str | None:
    """``ssh -O forward|cancel`` one forward on a running tunnel's master.  None if it worked, else why not."""
    argv = [settings.ssh, "-o", "BatchMode=yes", "-o", f"ControlPath={control}", "-O", op, dict(KINDS)[kind], spec,
            dst.ssh]  # fmt: skip
    log.debug("running %s", argv)
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=20, check=False, env=env())
    except (OSError, subprocess.TimeoutExpired) as e:
        return str(e)
    return None if r.returncode == 0 else (r.stderr or r.stdout).strip() or f"exit {r.returncode}"


def config_forwards(settings: Settings, dst: Host, tag: str = "") -> list[str]:
    """Forwards your ssh config adds to every connection to ``dst``.

    ssh would add them to the tunnel's own, and ExitOnForwardFailure makes
    the tunnel fail whenever another session already holds one of them.
    """
    argv = [settings.ssh, "-G", *(tag_args(settings, tag) if tag else []), dst.ssh]
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        log.debug("%s: %s", argv, e)
        return []
    return [line for line in out.splitlines() if line.split(" ", 1)[0] in
            ("localforward", "remoteforward", "dynamicforward")]  # fmt: skip


# Run with `sh -s` on the far side (your login shell may not be POSIX).  It
# kills only your own sshd *session* processes without a tty ("sshd: you@notty",
# what a dropped tunnel leaves behind) that listen on one of the ports.
RECLAIM_SH = r"""
for port in {ports}; do
  for pid in $(ss -Hltnp "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    [ -O /proc/$pid ] || continue
    cmd=$(tr '\0' ' ' < /proc/$pid/cmdline)
    case "$cmd" in
      sshd*@notty*) echo "port $port: killing stale $pid ($cmd)"; kill $pid ;;
      *) echo "port $port: held by $pid ($cmd), leaving it" ;;
    esac
  done
done
"""


def reclaim(link: Link, settings: Settings, ports: list[int]) -> str:
    """Free remote ports a dead connection of ours still holds.  Returns what happened."""
    argv = base_argv(settings, link.tunnel.ssh_options) + [link.dst.ssh, "sh", "-s"]
    script = RECLAIM_SH.format(ports=" ".join(str(p) for p in ports))
    log.debug("reclaim: %s", argv)
    try:
        r = subprocess.run(argv, input=script, capture_output=True, text=True, timeout=120, env=env())
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"reclaim failed: {e}"
    out = (r.stdout + r.stderr).strip()
    lines = [ln for ln in out.splitlines() if not ln.startswith("Authenticated to")]
    return "\n".join(lines) or "nothing found holding them"


def parse_ss(out: str) -> dict[int, list[tuple[str, int | None]]]:
    """``ss -Hltne`` output: port -> [(address, uid)] of TCP listeners."""
    res: dict[int, list[tuple[str, int | None]]] = {}
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 4 or ":" not in fields[3]:
            continue
        addr, _, port = fields[3].rpartition(":")
        if not port.isdigit():
            continue
        m = re.search(r"\buid:(\d+)", line)
        res.setdefault(int(port), []).append((addr, int(m.group(1)) if m else None))
    return res


def local_listeners() -> dict[int, list[tuple[str, int | None]]]:
    try:
        return parse_ss(subprocess.run(["ss", "-Hltne"], capture_output=True, text=True, timeout=10).stdout)
    except (OSError, subprocess.TimeoutExpired):
        return {}


def remote_listeners(dst: Host, settings: Settings, extra: list[str] = ()) -> tuple[int, dict]:
    """(your uid there, its TCP listeners), over one ssh connection."""
    argv = base_argv(settings, extra) + [dst.ssh, "id -u; ss -Hltne"]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=120, env=env())
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(str(e)) from None
    first, _, rest = r.stdout.partition("\n")
    if r.returncode or not first.strip().isdigit():
        err = [ln for ln in r.stderr.splitlines() if not ln.startswith("Authenticated to")]
        raise RuntimeError("; ".join(err) or f"ssh exited {r.returncode}")
    return int(first), parse_ss(rest)


def describe(entries: list[tuple[str, int | None]], my_uid: int | None) -> str:
    """Who holds a port, as far as an unprivileged user can tell.

    ssh (client and server) makes itself undumpable, which hides its open
    files even from its own user, so ``ss -p`` can't name it: the owner's
    uid is all there is.
    """
    if not entries:
        return "free"
    uids = {u for _, u in entries}
    if uids == {my_uid}:
        return "in use by one of your processes"
    return "in use by " + ", ".join("unknown" if u is None else "you" if u == my_uid else f"uid {u}"
                                    for u in sorted(uids, key=str))  # fmt: skip
