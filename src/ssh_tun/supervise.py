"""``ssh-tun run LINK``: keep one ssh tunnel up, retrying slowly.

After a failure the wait starts at ``backoff_min`` and doubles up to
``backoff_max``; a connection that stayed up ``stable_after`` seconds resets
it.  Besides that, every connection attempt on this host (all links, and
the reclaim connections) passes one gate that spaces them at least
``attempt_gap`` seconds apart.  Neither can go below 5 seconds.

Signals: TERM/INT stop; USR1 retries now (``ssh-tun up`` on a running link),
still through the gate; HUP (``systemctl --user reload``, from ``ssh-tun
sync``) rereads the config.

The ssh runs as the master of a private control socket, so a HUP that only
adds or removes forwards applies them to the live connection (``ssh -O
forward`` / ``-O cancel``) and the link's other connections carry on.  Any
other change, or a forward the master refuses, reconnects at once (through
the gate, without backoff).
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import random
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from ssh_tun import ssh
from ssh_tun.config import FLOOR, Config, ConfigError, Link, load, runtime_dir

log = logging.getLogger(__name__)

_REMOTE_FAIL = re.compile(r"remote port forwarding failed for listen port (\d+)")
_LOCAL_FAIL = re.compile(r"(?:bind \[?[^\]]*\]?:(\d+): Address already in use|cannot listen to port: (\d+))")


def state_path(link_name: str) -> Path:
    return runtime_dir() / f"{link_name}.json"


def control_path(link_name: str) -> Path:
    """The link's own ssh control socket (never shared with your sessions)."""
    return runtime_dir() / f"{link_name}.ctl"


def read_state(link_name: str) -> dict:
    try:
        return json.loads(state_path(link_name).read_text())
    except (OSError, ValueError):
        return {}


def gate(gap: float, path: Path | None = None, stop: threading.Event | None = None) -> None:
    """Wait until ``gap`` seconds have passed since the last attempt by any link."""
    # callers apply the FLOOR (tests scale it down)
    path = path or runtime_dir() / "gate"
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            last = float(os.pread(fd, 64, 0) or 0)
        except ValueError:
            last = 0.0
        wait = last + gap - time.time()
        if wait > 0:
            log.debug("gate: waiting %.1fs", min(wait, gap))
            if stop:
                stop.wait(min(wait, gap))
            else:
                time.sleep(min(wait, gap))
        data = f"{time.time():.3f}".encode()
        os.ftruncate(fd, 0)
        os.pwrite(fd, data, 0)
    finally:
        os.close(fd)


@dataclass
class Attempt:
    rc: int | None = None
    uptime: float = 0.0
    connected: bool = False
    stale_remote: set[int] = field(default_factory=set)
    busy_local: set[int] = field(default_factory=set)
    last_line: str = ""


class Supervisor:
    def __init__(self, link_name: str, cfg_path: Path | None = None, host: str | None = None, *,
                 time_scale: float = 1.0, gate_path: Path | None = None):  # fmt: skip
        self.link_name = link_name
        self.cfg_path = cfg_path
        self.host = host
        self.scale = time_scale  # tests shrink every wait; nothing else does
        self.gate_path = gate_path
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.proc: subprocess.Popen | None = None
        self.state: dict = {"pid": os.getpid(), "link": link_name}
        self.control = control_path(link_name)
        self.reload = threading.Event()
        self.reconnect = False  # the next end of ssh is ours: no backoff
        self.live: tuple[Config, Link] | None = None  # what the connected ssh runs with
        self.lock = threading.Lock()

    # -- state ----------------------------------------------------------------

    def _set(self, **kw) -> None:
        self.state.update(kw, at=time.time())
        p = state_path(self.link_name)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state))
        tmp.replace(p)

    # -- signals --------------------------------------------------------------

    def _on_stop(self, signum, frame) -> None:
        self.stop.set()
        self.wake.set()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    def _on_kick(self, signum, frame) -> None:
        log.info("asked to retry now")
        self.kicked = True
        self.wake.set()

    def _on_reload(self, signum, frame) -> None:
        self.reload.set()

    # -- live config changes ----------------------------------------------------

    def _reloader(self) -> None:
        while not self.stop.is_set():
            self.reload.wait(1.0)
            if self.reload.is_set() and not self.stop.is_set():
                self.reload.clear()
                self.apply_reload()

    def _restart_ssh(self, why: str) -> None:
        log.info("%s; reconnecting", why)
        self.reconnect = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    def apply_reload(self) -> None:
        """Bring the running connection in line with the config, live where only forwards changed."""
        with self.lock:
            try:
                new = self._resolve(self.live)
            except ConfigError as e:
                log.error("reload: %s", e)
                return
            if new is None:
                log.warning("%s is no longer configured for this host; exiting", self.link_name)
                self.stop.set()
                self.wake.set()
                if self.proc and self.proc.poll() is None:
                    self.proc.terminate()
                return
            if self.live is None:
                log.info("config reread; the next connection uses it")
                return
            (ocfg, old), (ncfg, link) = self.live, new
            if ssh.tunnel_argv(old, ocfg.settings, self.control, False) != \
                    ssh.tunnel_argv(link, ncfg.settings, self.control, False):  # fmt: skip
                self._restart_ssh("ssh options changed")
                return
            gone = [f for f in old.forwards if f not in link.forwards]
            added = [f for f in link.forwards if f not in old.forwards]
            for op, fwds in (("cancel", gone), ("forward", added)):
                for kind, spec in fwds:
                    if err := ssh.forward_op(ncfg.settings, self.control, link.dst, op, kind, spec):
                        self._restart_ssh(f"{op} {kind} {spec} failed ({err})")
                        return
                    log.info("%s %s %s", "added" if op == "forward" else "cancelled", kind, spec)
            if not gone and not added:
                log.info("config reread; nothing to change")
            self.live = new

    # -- main loop ------------------------------------------------------------

    def _resolve(self, last: tuple[Config, Link] | None) -> tuple[Config, Link] | None:
        try:
            cfg = load(self.cfg_path)
            return cfg, cfg.link(self.link_name, cfg.host(self.host))
        except ConfigError as e:
            if last:
                log.error("%s; keeping the previous settings", e)
                return last
            raise
        except KeyError:
            return None

    def run(self) -> int:
        signal.signal(signal.SIGTERM, self._on_stop)
        signal.signal(signal.SIGINT, self._on_stop)
        signal.signal(signal.SIGUSR1, self._on_kick)
        signal.signal(signal.SIGHUP, self._on_reload)
        threading.Thread(target=self._reloader, name="reload", daemon=True).start()
        self.kicked = False
        failures = 0
        current: tuple[Config, Link] | None = None
        warned = False
        try:
            while not self.stop.is_set():
                try:
                    current = self._resolve(current)
                except ConfigError as e:
                    log.critical("%s", e)
                    return 2
                if current is None:
                    log.warning("%s is no longer configured for this host; exiting", self.link_name)
                    return 0
                cfg, link = current
                s = cfg.settings
                if not warned:
                    warned = True
                    tag = f"ssh-tun-{link.tunnel.name}"
                    if extra := ssh.config_forwards(s, link.dst, tag):
                        log.warning("your ssh config adds forwards to every connection to %s, this tunnel's too, "
                                    "and they will make it fail if another session holds them: %s",
                                    link.dst.ssh, "; ".join(extra))  # fmt: skip
                self._set(state="waiting", detail="for the attempt gate")
                gate(max(s.attempt_gap, FLOOR) * self.scale, self.gate_path, self.stop)
                if self.stop.is_set():
                    break
                att = self._attempt(current)
                if self.stop.is_set():
                    break
                if self.reconnect:  # we ended it, to apply a config change: no backoff
                    self.reconnect = False
                    failures = 0
                    continue
                failures = 0 if att.uptime >= s.stable_after * self.scale else failures
                failures += 1
                delay = min(s.backoff_min * s.backoff_factor ** (failures - 1), s.backoff_max)
                why = self._explain(att, cfg, link)
                if att.stale_remote and link.tunnel.reclaim:
                    ports = sorted(p for p in att.stale_remote if p in link.remote_ports())
                    if ports:
                        gate(max(s.attempt_gap, FLOOR) * self.scale, self.gate_path, self.stop)
                        if self.stop.is_set():
                            break
                        log.warning("reclaiming port(s) %s on %s: %s", ports, link.dst.name,
                                    ssh.reclaim(link, s, ports))  # fmt: skip
                wait = max(FLOOR, delay * random.uniform(0.9, 1.1)) * self.scale
                log.warning("ssh to %s %s; retry %d in %.0fs", link.dst.ssh, why, failures, wait)
                self._set(state="backoff", detail=why, retry_at=time.time() + wait, failures=failures)
                self.wake.clear()
                self.wake.wait(wait)
                if self.kicked:
                    self.kicked = False
                    failures = 0
        finally:
            state_path(self.link_name).unlink(missing_ok=True)
        log.info("stopped")
        return 0

    def _attempt(self, current: tuple[Config, Link]) -> Attempt:
        cfg, link = current
        self.control.unlink(missing_ok=True)  # a stale one (ssh was killed) would disable the master
        argv = ssh.tunnel_argv(link, cfg.settings, self.control)
        log.debug("running %s", argv)
        att = Attempt()
        t0 = time.monotonic()
        self._set(state="connecting", detail="", since=time.time())
        try:
            self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, env=ssh.env(),
                                         stderr=subprocess.PIPE, text=True, errors="replace")  # fmt: skip
        except OSError as e:
            att.last_line = f"can't run {argv[0]}: {e}"
            return att
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            line = line.rstrip()
            if not line:
                continue
            if line.startswith("Authenticated to"):
                att.connected = True
                with self.lock:
                    self.live = current
                log.info("connected: %s", line)
                self._set(state="up", detail="", since=time.time())
                continue
            if m := _REMOTE_FAIL.search(line):
                att.stale_remote.add(int(m.group(1)))
            if m := _LOCAL_FAIL.search(line):
                att.busy_local.add(int(m.group(1) or m.group(2)))
            if line.startswith("debug"):
                log.debug("ssh: %s", line)
            else:
                log.info("ssh: %s", line)
                att.last_line = line
        att.rc = self.proc.wait()
        att.uptime = time.monotonic() - t0
        with self.lock:
            self.proc = None
            self.live = None
        return att

    def _explain(self, att: Attempt, cfg: Config, link: Link) -> str:
        if att.stale_remote:
            return f"couldn't listen on its remote port(s) {sorted(att.stale_remote)} (in use there)"
        if att.busy_local:
            return f"couldn't listen on local port(s) {'; '.join(busy_local(att.busy_local, cfg, link))}"
        up = f" after {dur(att.uptime)} up" if att.connected else ""
        last = f": {att.last_line}" if att.last_line else ""
        return f"exited ({att.rc}){up}{last}"


def busy_local(ports, cfg: Config, link: Link) -> list[str]:
    """Why each local port couldn't be bound, as best we can tell."""
    mine = set(link.listeners())
    held = ssh.local_listeners()
    out = []
    for p in sorted(ports):
        key = (link.src.name, f"tcp:{p}")
        holder = ssh.describe(held.get(p, []), os.getuid())
        if key not in mine:
            out.append(f"{p} (not this tunnel's: your ssh config adds it; {holder})")
            continue
        rivals = [lk.name for lk in cfg.links(link.src) if lk.name != link.name and key in lk.listeners()]
        if rivals:
            out.append(f"{p} (also forwarded by {', '.join(rivals)}: a config clash, see `ssh-tun check`)")
        else:
            out.append(f"{p} ({holder})")
    return out


def dur(sec: float) -> str:
    sec = int(sec)
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if sec >= n:
            return f"{sec // n}{unit}"
    return f"{sec}s"
