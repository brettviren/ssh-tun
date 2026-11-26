import itertools
import json
import os
import signal
import stat
import threading
import time

import pytest

from ssh_tun.config import config_path
from ssh_tun.supervise import Supervisor, control_path, gate, read_state, state_path

SCALE = 0.01  # 5s floor -> 50ms, backoff_min 10s -> 100ms

FAKE_SSH = r"""#!/bin/sh
case " $* " in
  *" -O "*) echo "$*" >> "$FAKE/ops"; [ -f "$FAKE/op-fail" ] && { echo "mux_client_forward: forwarding request failed" >&2; exit 255; }; exit 0;;
  *" -V "*) echo "OpenSSH_8.7p1, fake" >&2; exit 0;;
  *" -G "*) [ -f "$FAKE/config-forwards" ] && cat "$FAKE/config-forwards"; exit 0;;
  *" sh -s "*) cat > "$FAKE/reclaim-script"; echo "$*" >> "$FAKE/reclaims";
               echo "port 22001: killing stale 123 (sshd: me@notty)"; exit 0;;
esac
echo "$(date +%s.%N) $*" >> "$FAKE/attempts"
echo "${SSH_ASKPASS_REQUIRE:-unset}" > "$FAKE/askpass"
case "$(cat "$FAKE/mode")" in
  up)          echo 'Authenticated to w ([10.0.0.1]:22) using "publickey".' >&2; exec sleep 30;;
  remote-fail) echo 'Authenticated to w ([10.0.0.1]:22) using "publickey".' >&2
               echo 'Error: remote port forwarding failed for listen port 22001' >&2; exit 255;;
  local-fail)  echo 'bind [127.0.0.1]:22001: Address already in use' >&2
               echo 'channel_setup_fwd_listener_tcpip: cannot listen to port: 22001' >&2; exit 255;;
  *)           echo 'ssh: connect to host w port 22: Connection refused' >&2; exit 255;;
esac
"""


@pytest.fixture
def fake(tmp_path, monkeypatch):
    d = tmp_path / "fake"
    d.mkdir()
    ssh = d / "ssh"
    ssh.write_text(FAKE_SSH)
    ssh.chmod(ssh.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("FAKE", str(d))
    (d / "mode").write_text("fail")
    config_path().write_text(f"""
[settings]
ssh = "{ssh}"
[hosts.haiku]
id = 1
[hosts.w]
id = 0
[tunnels.st]
from = "haiku"
to = "w"
keep = "always"
local = ["22001:localhost:22000"]
remote = ["22001:localhost:22000"]
""")
    return d


def attempts(fake):
    try:
        return [float(line.split()[0]) for line in (fake / "attempts").read_text().splitlines()]
    except FileNotFoundError:
        return []


def run_for(seconds, sup=None, during=None):
    sup = sup or Supervisor("st.w", time_scale=SCALE)
    if during:
        threading.Timer(during[0], during[1]).start()
    threading.Timer(seconds, os.kill, (os.getpid(), signal.SIGTERM)).start()
    return sup.run()


def test_backoff_doubles(fake):
    assert run_for(1.6) == 0
    t = attempts(fake)
    gaps = [b - a for a, b in itertools.pairwise(t)]
    # 100ms, 200ms, 400ms, 800ms (+-10%): four or five attempts, never faster than the floor
    assert 4 <= len(t) <= 5, gaps
    for i, g in enumerate(gaps):
        assert 0.1 * 2**i * 0.85 < g < 0.1 * 2**i * 1.5 + 0.1, gaps
    assert not state_path("st.w").exists()


def test_args_and_state(fake):
    (fake / "mode").write_text("up")
    seen = {}
    run_for(0.6, during=(0.4, lambda: seen.update(read_state("st.w"))))
    line = (fake / "attempts").read_text()
    assert "-N -o ExitOnForwardFailure=yes" in line and "-o BatchMode=yes" in line
    assert f"-o ControlMaster=yes -o ControlPath={control_path('st.w')}" in line and "-o ControlPersist=no" in line
    assert "-L 22001:localhost:22000 -R 22001:localhost:22000 w" in line
    assert "-P" not in line.split()  # OpenSSH 8.7 has no tags
    assert seen["state"] == "up" and seen["pid"] == os.getpid()
    assert (fake / "askpass").read_text().strip() == "never"  # a ProxyJump's ssh won't pop up ssh-askpass
    assert len(attempts(fake)) == 1


def test_stable_connection_resets_backoff(fake, monkeypatch):
    # up for longer than stable_after (60s * SCALE = 0.6s), then dropped: the next try waits only backoff_min
    (fake / "mode").write_text("up")
    sup = Supervisor("st.w", time_scale=SCALE)

    def drop():
        (fake / "mode").write_text("fail")
        sup.proc.terminate()

    run_for(1.2, sup, during=(0.75, drop))
    t = attempts(fake)
    assert len(t) >= 3 and 0.08 < t[2] - t[1] < 0.2 + 0.1


def test_remote_port_held_is_reclaimed(fake):
    (fake / "mode").write_text("remote-fail")
    run_for(0.3)
    script = (fake / "reclaim-script").read_text()
    assert "for port in 22001; do" in script and "sshd*@notty*" in script
    assert (fake / "reclaims").read_text().split()[-3:] == ["w", "sh", "-s"]


def test_kick_retries_now(fake):
    sup = Supervisor("st.w", time_scale=1.0)  # real waits: 10s after the first failure
    t0 = time.time()
    run_for(0.6 + 5.5, sup, during=(5.3, lambda: os.kill(os.getpid(), signal.SIGUSR1)))
    t = attempts(fake)
    # first try at once; the kick skips the 10s wait, but the 5s gate still spaces the tries
    assert len(t) == 2 and t[0] - t0 < 1 and 5.2 < t[1] - t[0] < 6.0


def test_config_forwards_warned(fake, caplog):
    (fake / "config-forwards").write_text("localforward 1993 localhost:993\n")
    run_for(0.15)
    assert "localforward 1993 localhost:993" in caplog.text


def test_local_port_busy_explained(fake, caplog):
    (fake / "mode").write_text("local-fail")
    run_for(0.15)
    assert "couldn't listen on local port(s) 22001" in caplog.text


def test_removed_link_exits(fake):
    config_path().write_text(config_path().read_text().replace('to = "w"', 'to = "haiku"'))
    assert Supervisor("st.w", time_scale=SCALE).run() == 0
    assert attempts(fake) == []


def test_gate_spaces_attempts_across_threads(tmp_path):
    times = []
    lock = threading.Lock()

    def go():
        gate(0.2, tmp_path / "gate")
        with lock:
            times.append(time.time())

    ts = [threading.Thread(target=go) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    times.sort()
    assert all(b - a >= 0.19 for a, b in itertools.pairwise(times)), times
    assert json.loads((tmp_path / "gate").read_text()) == pytest.approx(times[-1], abs=0.05)


SS = """LISTEN 0 128 127.0.0.1:22001 0.0.0.0:* uid:1000 ino:1 sk:1 cgroup:/x <->
LISTEN 0 128 [::1]:22001 [::]:* uid:1000 ino:2 sk:2
LISTEN 0 128 0.0.0.0:3128 0.0.0.0:* uid:13 ino:3 sk:3
LISTEN 0 128 *:22 *:* ino:4 sk:4
"""


def test_parse_ss_and_describe():
    from ssh_tun.ssh import describe, parse_ss

    got = parse_ss(SS)
    assert got[22001] == [("127.0.0.1", 1000), ("[::1]", 1000)] and got[22] == [("*", None)]
    assert describe(got[22001], 1000) == "in use by one of your processes"
    assert describe(got[3128], 1000) == "in use by uid 13"
    assert describe([], 1000) == "free"


def test_busy_local_names_the_cause(fake, monkeypatch):
    from ssh_tun import supervise
    from ssh_tun.config import load

    monkeypatch.setattr(supervise.ssh, "local_listeners", lambda: {22001: [("127.0.0.1", os.getuid())],
                                                                   1993: [("127.0.0.1", os.getuid())]})
    text = config_path().read_text() + '\n[hosts.w2]\nid = 1\n[tunnels.st2]\nfrom = "haiku"\nto = "w2"\n' \
        'local = ["22001:localhost:22000"]\n'
    config_path().write_text(text)
    cfg = load()
    link = cfg.link("st.w", cfg.host("haiku"))
    foreign, clash = supervise.busy_local({22001, 1993}, cfg, link)
    assert foreign == "1993 (not this tunnel's: your ssh config adds it; in use by one of your processes)"
    assert clash == "22001 (also forwarded by st2.w2: a config clash, see `ssh-tun check`)"


def _edit_forwards(local):
    text = config_path().read_text().replace('local = ["22001:localhost:22000"]', f"local = {local!r}".replace("'", '"'))
    config_path().write_text(text)


def test_reload_adds_and_cancels_forwards_live(fake):
    """HUP with only forwards changed: -O forward / -O cancel on the master, no reconnect."""
    (fake / "mode").write_text("up")

    def change():
        _edit_forwards(["22002:localhost:80"])
        os.kill(os.getpid(), signal.SIGHUP)

    run_for(2.5, during=(0.5, change))
    ops = (fake / "ops").read_text().splitlines()
    ctl = control_path("st.w")
    assert ops == [f"-o BatchMode=yes -o ControlPath={ctl} -O cancel -L 22001:localhost:22000 w",
                   f"-o BatchMode=yes -o ControlPath={ctl} -O forward -L 22002:localhost:80 w"]
    assert len(attempts(fake)) == 1  # the connection stayed up


def test_reload_reconnects_when_forward_refused(fake):
    (fake / "mode").write_text("up")
    (fake / "op-fail").write_text("")

    def change():
        _edit_forwards(["22002:localhost:80"])
        os.kill(os.getpid(), signal.SIGHUP)

    run_for(2.5, during=(0.5, change))
    lines = (fake / "attempts").read_text().splitlines()
    assert len(lines) == 2 and "-L 22002:localhost:80" in lines[1]  # reconnected at once, new forwards


def test_reload_reconnects_when_ssh_options_change(fake):
    (fake / "mode").write_text("up")

    def change():
        config_path().write_text(config_path().read_text().replace('keep = "always"', 'keep = "always"\nssh_options = ["-4"]'))
        os.kill(os.getpid(), signal.SIGHUP)

    run_for(2.5, during=(0.5, change))
    assert not (fake / "ops").exists()
    lines = (fake / "attempts").read_text().splitlines()
    assert len(lines) == 2 and " -4 " in lines[1]

