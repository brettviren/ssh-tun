import pytest
from conftest import EXAMPLE

from ssh_tun.config import ConfigError, Host, Selector, evaluate, expand, listener, load, parse


def cfg_of(text, tmp_path):
    return parse(text, tmp_path / "c.toml")


def test_selectors():
    h = Host("haiku", ["home", "desktop", "seat"])
    for sel, want in [("home+seat", True), ("work+seat", False), ("home+!laptop", True), ("work, haiku", True),
                      ("*", True), (["work", "seat"], True), ("!home", False)]:
        assert Selector.parse(sel, "t").matches(h) == want, sel
    for bad in ["", "a++b", "a+b c", "!"]:
        with pytest.raises(ConfigError):
            Selector.parse(bad, "t")


def test_expressions():
    names = {"from_id": 3, "to_id": 1, "from": "hokum"}
    assert evaluate("22000 + 10*to_id + from_id", names, "t") == 22013
    assert expand("{22000 + from_id}:localhost:{22000}", names, "t") == "22003:localhost:22000"
    assert expand("{from}", names, "t") == "hokum"
    for bad in ["__import__('os')", "from_id ** 2", "a.b", "'x'", "1/2", "from + 1"]:
        with pytest.raises(ConfigError):
            evaluate(bad, names, "t")
    with pytest.raises(ConfigError, match="give the host an `id`"):
        evaluate("to_id", {"to_id": None}, "t")


def test_listeners():
    assert listener("local", "22001:localhost:22000", "t") == "tcp:22001"
    assert listener("local", "127.0.0.1:22001:localhost:22000", "t") == "tcp:22001"
    assert listener("local", "[::1]:22001:localhost:22000", "t") == "tcp:22001"
    assert listener("local", "/run/x.sock:/run/y.sock", "t") == "unix:/run/x.sock"
    assert listener("local", "8080:/run/y.sock", "t") == "tcp:8080"
    assert listener("remote", "1080", "t") == "tcp:1080"
    assert listener("dynamic", "127.0.0.1:1080", "t") == "tcp:1080"
    for kind, bad in [("local", "x:localhost:1"), ("local", "99999:h:1"), ("local", "1080"), ("local", "a:b:c:d:e")]:
        with pytest.raises(ConfigError):
            listener(kind, bad, "t")


def test_example(monkeypatch):
    cfg = load(EXAMPLE)
    ports = {(lk.src.name, lk.dst.name): lk.forwards[0][1].split(":")[0]
             for lk in cfg.all_links() if lk.tunnel.name == "syncthing"}
    # the ports the old ssh configs used for hierocles are kept
    assert ports == {("haiku", "hierocles"): "22001", ("haiku", "wcgpu0"): "22011",
                     ("hokum", "hierocles"): "22003", ("hokum", "wcgpu0"): "22013"}
    assert cfg.collisions() == []
    # a host never tunnels to itself; heather is a work seat, not a home one
    assert [lk.name for lk in cfg.links(cfg.host("hierocles"))] == []
    assert [lk.name for lk in cfg.links(cfg.host("heather"))] == ["mail.hierocles", "http-proxy.hierocles"]
    assert cfg.links(cfg.host("unknown")) == []
    assert cfg.host("haiku").declared and not cfg.host("unknown").declared
    [block] = cfg.aliases_on(cfg.host("wcgpu0"))
    assert "Host gitea-home\n    HostName localhost\n    Port 2222" in block
    assert cfg.aliases_on(cfg.host("haiku")) == []


def test_select(tmp_path):
    cfg = load(EXAMPLE)
    haiku = cfg.host("haiku")
    assert [lk.name for lk in cfg.select(["syncthing"], haiku)] == ["syncthing.hierocles", "syncthing.wcgpu0"]
    assert [lk.name for lk in cfg.select(["mail.hierocles", "mail"], haiku)] == ["mail.hierocles"]
    with pytest.raises(ConfigError, match="no tunnel"):
        cfg.select(["nope"], haiku)
    with pytest.raises(ConfigError, match="no link from"):
        cfg.select(["syncthing"], cfg.host("wcgpu0"))


def test_collisions(tmp_path):
    cfg = cfg_of("""
[hosts.a]
tags = ["home"]
[hosts.b]
tags = ["home"]
[hosts.w]
[tunnels.git]
from = "home"
to = "w"
remote = ["2222:localhost:22"]
""", tmp_path)
    [msg] = cfg.collisions()
    assert "w: tcp:2222" in msg and "git.w (from a)" in msg and "(from b)" in msg


def test_missing_id_is_an_error(tmp_path):
    with pytest.raises(ConfigError, match="to_id is not set"):
        cfg_of("""
[hosts.a]
id = 1
[hosts.w]
[tunnels.s]
from = "a"
to = "w"
local = ["{22000 + to_id}:localhost:22000"]
""", tmp_path)


@pytest.mark.parametrize("text,msg", [
    ("[settings]\nbackoff_min = 1", "at least 5"),
    ("[settings]\nattempt_gap = 0", "at least 5"),
    ("[settings]\nbogus = 1", "unknown key"),
    ("[hosts.a]\ntags = 'x'", "list of strings"),
    ("[tunnels.t]\nfrom='a'\nto='b'", "at least one of"),
    ("[tunnels.t]\nfrom='a'\nto='b'\nlocal=['1:h:1']\nkeep='sometimes'", "keep must be"),
    ("[tunnels.'a.b']\nfrom='a'\nto='b'\nlocal=['1:h:1']", "names may only"),
    ("[tunnels.t]\nfrom='a'\nto='b'\nlocal=['1:h:1']\nvars={p='open(1)'}", "only integers"),
    ("bogus = 1", "unknown top-level"),
    ("x = [", "c.toml"),
])
def test_bad_configs(tmp_path, text, msg):
    with pytest.raises(ConfigError, match=msg):
        cfg_of(text, tmp_path)


def test_missing_config_is_empty(tmp_path):
    cfg = load(tmp_path / "none.toml")
    assert cfg.hosts == {} and cfg.tunnels == {}
