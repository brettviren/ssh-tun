import os

import tomlkit
from conftest import FakeSystemctl, example_text

from ssh_tun import units
from ssh_tun.config import config_path, load

ARGV0 = ["/usr/bin/python3", "-m", "ssh_tun"]


def setup(tmp_path, text=None):
    config_path().write_text(text if text is not None else example_text(tmp_path))
    return load()


def sync(tmp_path, sysctl, host="haiku", text=None):
    cfg = setup(tmp_path, text)
    return [str(c) for c in units.sync(cfg, cfg.host(host), sysctl, ARGV0)]


def test_first_sync_enables_and_starts(tmp_path):
    s = FakeSystemctl()
    changes = sync(tmp_path, s)
    names = sorted(p.name for p in units.unit_dir().iterdir())
    assert names == ["ssh-tun-gitea-home.hierocles.service", "ssh-tun-gitea-home.wcgpu0.service",
                     "ssh-tun-http-proxy.hierocles.service", "ssh-tun-mail.hierocles.service",
                     "ssh-tun-syncthing.hierocles.service", "ssh-tun-syncthing.wcgpu0.service"]
    assert s.enabled == s.active == set(names)
    assert "added: ssh-tun-syncthing.wcgpu0.service" in changes
    text = (units.unit_dir() / "ssh-tun-syncthing.wcgpu0.service").read_text()
    assert text.startswith(units.MARK)
    assert "ExecStart=/usr/bin/python3 -m ssh_tun --config" in text
    assert "--host haiku -l info run syncthing.wcgpu0" in text
    assert "WantedBy=default.target" in text and "Restart=on-failure" in text
    # nothing lands on haiku, so no ssh aliases file
    assert not (tmp_path / "ssh" / "config.ssh-tun").exists()
    # a second sync changes nothing
    s.calls.clear()
    assert sync(tmp_path, s) == []
    assert s.calls == [("show", "-p", "Id,ActiveState,SubState,UnitFileState,MainPID", "--", *names)]


def test_forward_change_reloads_running_and_leaves_stopped_alone(tmp_path):
    s = FakeSystemctl()
    sync(tmp_path, s)
    s.active.discard("ssh-tun-syncthing.wcgpu0.service")  # `ssh-tun down`
    s.calls.clear()
    text = example_text(tmp_path).replace('"22000 + 10*to_id', '"23000 + 10*to_id')
    changes = sync(tmp_path, s, text=text)
    # only forwards changed: reloaded (ssh-tun run applies them live), not restarted
    assert changes == ["updated: ssh-tun-syncthing.hierocles.service",
                       "reloaded: ssh-tun-syncthing.hierocles.service",
                       "updated: ssh-tun-syncthing.wcgpu0.service"]
    assert ("reload", "ssh-tun-syncthing.hierocles.service") in s.calls
    assert "ssh-tun-syncthing.wcgpu0.service" not in s.active
    assert "23011:localhost:22000" in (units.unit_dir() / "ssh-tun-syncthing.wcgpu0.service").read_text()


def test_other_change_restarts_running(tmp_path):
    """Anything but forwards (here the ssh options) needs a new connection: restart."""
    s = FakeSystemctl()
    sync(tmp_path, s)
    doc = tomlkit.parse(example_text(tmp_path))
    doc["tunnels"]["http-proxy"]["ssh_options"] = ["-4"]
    changes = sync(tmp_path, s, text=tomlkit.dumps(doc))
    assert "restarted: ssh-tun-http-proxy.hierocles.service" in changes
    assert not any(c.startswith("reloaded") for c in changes)
    text = (units.unit_dir() / "ssh-tun-http-proxy.hierocles.service").read_text()
    assert "ExecReload=/bin/kill -HUP $MAINPID" in text and "# base: " in text


def test_remove_and_keep_changes(tmp_path):
    s = FakeSystemctl()
    sync(tmp_path, s)
    doc = tomlkit.parse(example_text(tmp_path))
    doc["tunnels"]["mail"]["keep"] = "manual"
    doc["tunnels"]["http-proxy"]["keep"] = "session"
    del doc["tunnels"]["gitea-home"]
    text = tomlkit.dumps(doc)
    s.active.discard("ssh-tun-http-proxy.hierocles.service")
    s.calls.clear()
    changes = sync(tmp_path, s, text=text)
    assert "removed: ssh-tun-gitea-home.wcgpu0.service" in changes
    assert not (units.unit_dir() / "ssh-tun-gitea-home.wcgpu0.service").exists()
    assert "ssh-tun-gitea-home.wcgpu0.service" not in s.active | s.enabled
    # always -> manual: disabled, still running (restarted with the new unit)
    assert "disabled: ssh-tun-mail.hierocles.service" in changes
    assert "ssh-tun-mail.hierocles.service" in s.active - s.enabled
    assert "WantedBy" not in (units.unit_dir() / "ssh-tun-mail.hierocles.service").read_text()
    # always -> session: re-enabled under the session target, not started without a session
    proxy = "ssh-tun-http-proxy.hierocles.service"
    assert f"disabled: {proxy}" in changes and f"enabled: {proxy}" in changes
    assert "PartOf=graphical-session.target" in (units.unit_dir() / proxy).read_text()
    assert proxy not in s.active


def test_running_link_to_session_without_session_is_stopped(tmp_path):
    """always -> session while no graphical session is up: stop it, don't restart it."""
    s = FakeSystemctl()
    sync(tmp_path, s)
    proxy = "ssh-tun-http-proxy.hierocles.service"
    assert proxy in s.active
    doc = tomlkit.parse(example_text(tmp_path))
    doc["tunnels"]["http-proxy"]["keep"] = "session"
    changes = sync(tmp_path, s, text=tomlkit.dumps(doc))
    assert f"stopped: {proxy}" in changes and f"restarted: {proxy}" not in changes
    assert proxy not in s.active and proxy in s.enabled
    # With the session up, a running session link whose forwards changed is reloaded.
    s.session = True
    s.active.add(proxy)
    doc["tunnels"]["http-proxy"]["local"] = ["3129:localhost:3128"]
    changes = sync(tmp_path, s, text=tomlkit.dumps(doc))
    assert f"reloaded: {proxy}" in changes


def test_session_started_when_session_is_up(tmp_path):
    s = FakeSystemctl(session=True)
    text = example_text(tmp_path).replace('keep = "always"', 'keep = "session"')
    sync(tmp_path, s, text=text)
    assert len(s.active) == 6


def test_ssh_include(tmp_path):
    s = FakeSystemctl()
    assert sync(tmp_path, s, host="wcgpu0") == [f"wrote: {tmp_path}/ssh/config.ssh-tun"]
    inc = (tmp_path / "ssh" / "config.ssh-tun").read_text()
    assert inc.startswith(units.MARK) and "Host gitea-home\n    HostName localhost\n    Port 2222" in inc
    assert sync(tmp_path, s, host="wcgpu0") == []
    # someone else's file is left alone
    (tmp_path / "ssh" / "config.ssh-tun").write_text("mine\n")
    assert sync(tmp_path, s, host="wcgpu0") == []
    assert (tmp_path / "ssh" / "config.ssh-tun").read_text() == "mine\n"


def test_foreign_units_left_alone(tmp_path):
    udir = units.unit_dir()
    udir.mkdir(parents=True)
    (udir / "ssh-tun-handmade.service").write_text("[Service]\nExecStart=/bin/true\n")
    s = FakeSystemctl()
    sync(tmp_path, s, text="")
    assert (udir / "ssh-tun-handmade.service").exists()


def test_install_uninstall(tmp_path):
    s = FakeSystemctl()
    cfg = setup(tmp_path)
    changes = [str(c) for c in units.install(cfg, cfg.host("haiku"), s, ARGV0)]
    assert changes[:3] == ["wrote: ssh-tun-sync.path", "wrote: ssh-tun-sync.service", "enabled: ssh-tun-sync.path"]
    path_unit = (units.unit_dir() / "ssh-tun-sync.path").read_text()
    assert f"PathChanged={config_path()}" in path_unit
    assert ("enable", "--now", "ssh-tun-sync.path") in s.calls
    changes = [str(c) for c in units.uninstall(cfg, s)]
    assert len(changes) == 8 and os.listdir(units.unit_dir()) == []


def test_exec_escaping():
    assert units._exec(["/a b/py", "50%", "$HOME"]) == "'/a b/py' 50%% '$$HOME'"
