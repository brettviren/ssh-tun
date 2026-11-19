import json

import pytest
from click.testing import CliRunner
from conftest import FakeSystemctl, example_text

from ssh_tun import cli as cli_mod
from ssh_tun.config import config_path, load


@pytest.fixture
def sysctl(monkeypatch):
    s = FakeSystemctl()
    monkeypatch.setattr(cli_mod.units, "Systemctl", lambda: s)
    return s


def run(*args, ok=True):
    r = CliRunner().invoke(cli_mod.cli, list(args))
    if ok:
        assert r.exit_code == 0, r.output
    return r


def test_build_config_from_cli(sysctl):
    config_path().write_text("# my tunnels\n\n[hosts.haiku]  # the desktop\ntags = [\"home\"]\n")
    run("host", "haiku", "-t", "seat", "--id", "1")
    run("host", "w1", "--tags", "work,desktop", "--id", "0", "--ssh", "w1.example.org")
    r = run("add", "st", "-f", "home+seat", "-t", "work+desktop", "--var", "port=22000 + 10*to_id + from_id",
            "-L", "{port}:localhost:22000", "-R", "{port}:localhost:22000", "-k", "always", "-d", "sync")
    assert "added: ssh-tun-st.w1.service" in r.output and "started: ssh-tun-st.w1.service" in r.output
    text = config_path().read_text()
    assert text.startswith("# my tunnels\n") and "# the desktop" in text
    assert 'vars = {port = "22000 + 10*to_id + from_id"}' in text
    cfg = load()
    assert cfg.hosts["haiku"].tags == ["home", "seat"] and cfg.hosts["w1"].ssh == "w1.example.org"
    [lk] = cfg.links(cfg.host("haiku"))
    assert lk.forward_args() == ["-L", "22001:localhost:22000", "-R", "22001:localhost:22000"]

    rows = json.loads(run("ls", "--json").output)
    assert rows == [{"link": "st.w1", "from": "haiku", "to": "w1", "keep": "always", "state": "active",
                     "forwards": "-L 22001:localhost:22000 -R 22001:localhost:22000"}]

    # an edit that would break the config isn't saved
    before = config_path().read_text()
    r = run("add", "bad", "-f", "haiku", "-t", "w1", "-L", "{nope}:localhost:1", ok=False)
    assert r.exit_code == 1 and "not saved" in r.output and "unknown name 'nope'" in r.output
    r = run("host", "w1", "--no-id", ok=False)
    assert "to_id is not set" in r.output
    assert config_path().read_text() == before
    r = run("add", "st", "-f", "haiku", "-t", "w1", "-L", "1:h:1", ok=False)
    assert "exists; use --replace" in r.output

    r = run("rm", "st")
    assert "removed: ssh-tun-st.w1.service" in r.output
    assert "st" not in load().tunnels
    run("host", "w1", "--rm")
    assert list(load().hosts) == ["haiku"]


def test_up_down_and_show(sysctl, tmp_path, monkeypatch):
    config_path().write_text(example_text(tmp_path).replace('keep = "always"', 'keep = "manual"'))
    r = run("up", ok=False)
    assert "nothing to start" in r.output
    r = run("up", "mail")
    assert "mail.hierocles: started" in r.output
    assert sysctl.active == {"ssh-tun-mail.hierocles.service"} and sysctl.enabled == set()
    # running already: up asks it to retry now
    kicked = []
    monkeypatch.setattr(cli_mod.os, "kill", lambda pid, sig: kicked.append((pid, sig)))
    real_show = sysctl.show
    monkeypatch.setattr(sysctl, "show", lambda units, *a: {u: {**d, "MainPID": "4242"}
                                                          for u, d in real_show(units, *a).items()})
    r = run("up", "mail.hierocles")
    assert "asked it to retry now" in r.output and kicked == [(4242, cli_mod.signal.SIGUSR1)]
    r = run("down", ok=False)
    assert r.exit_code == 2
    r = run("down", "--all")
    assert sysctl.active == set() and "syncthing.wcgpu0: stopped" in r.output
    r = run("show", "syncthing.wcgpu0")
    assert "local:  22011:localhost:22000" in r.output and "keep:   manual" in r.output
    r = run("ls")
    assert "syncthing.wcgpu0" in r.output and "down" in r.output
    r = run("ls", "-a")
    assert r.output.splitlines()[0].split()[:2] == ["FROM", "LINK"]


def test_ssh_config_and_hosts(sysctl, tmp_path, monkeypatch):
    config_path().write_text(example_text(tmp_path))
    monkeypatch.setenv("SSH_TUN_HOST", "wcgpu0")
    assert "Host gitea-home" in run("ssh-config").output
    out = run("hosts").output
    assert "* wcgpu0" in out and "id=1" in out
    assert "no tunnels from wcgpu0" in run("ls").output


def test_bad_config_is_reported(sysctl):
    config_path().write_text("[tunnels.x]\nfrom = 'a'\n")
    r = run("ls", ok=False)
    assert r.exit_code == 1 and "needs `to`" in r.output


def test_sync_dry_run(sysctl, tmp_path):
    config_path().write_text(example_text(tmp_path))
    r = run("sync", "-n")
    assert "would be added: ssh-tun-mail.hierocles.service" in r.output
    assert sysctl.active == set()
    run("sync")
    assert "in sync" in run("sync").output
