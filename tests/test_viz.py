import shutil

import pytest
from click.testing import CliRunner
from conftest import EXAMPLE

from ssh_tun import cli as cli_mod
from ssh_tun.config import config_path, load
from ssh_tun.viz import split_forward, to_dot


def test_split_forward():
    assert split_forward("local", "22001:localhost:22000") == ("22001", ("localhost", "22000"))
    assert split_forward("local", "127.0.0.1:22001:intranet:80") == ("22001", ("intranet", "80"))
    assert split_forward("local", "[::1]:8080:[::1]:80") == ("8080", ("::1", "80"))
    assert split_forward("local", "8080:/run/app.sock") == ("8080", ("localhost", "/run/app.sock"))
    assert split_forward("local", "/tmp/a.sock:/run/b.sock") == ("/tmp/a.sock", ("localhost", "/run/b.sock"))
    assert split_forward("remote", "1080") == ("1080", None)
    assert split_forward("dynamic", "127.0.0.1:1080") == ("1080", None)


def test_dot_of_example():
    dot = to_dot(load(EXAMPLE), groups=["home", "work"])
    # -L: entrance -> service; -R: declared client -> server, drawn reversed
    assert '"haiku":p22011 -> "wcgpu0":p22000 [color="#0072B2"' in dot and "dir=forward" in dot
    assert '"haiku":p22 -> "wcgpu0":p2222 [color="#D55E00"' in dot and "dir=back" in dot
    assert 'subgraph "cluster_home"' in dot and "CLASH" not in dot
    assert "label=" not in dot.split('"legend"')[0].split("->", 1)[1]  # no edge labels by default
    only = to_dot(load(EXAMPLE), ["mail"])
    assert "p22000" not in only and "wcgpu0" not in only


def test_clash_and_external_target(tmp_path):
    config_path().write_text("""
[hosts.a]
[hosts.b]
[hosts.c]
[tunnels.x]
from = "a"
to = "b, c"
local = ["8080:intranet:80"]
""")
    dot = to_dot(load())
    assert dot.count("CLASH") == 1
    assert '"intranet (via b)"' in dot and '"intranet (via c)"' in dot


@pytest.mark.skipif(not shutil.which("dot"), reason="needs GraphViz")
def test_viz_command(tmp_path):
    config_path().write_text(EXAMPLE.read_text())
    for name in ("t.png", "t.pdf", "t.svg", "t.dot"):
        r = CliRunner().invoke(cli_mod.cli, ["viz", "-o", str(tmp_path / name), "-g", "home,work"])
        assert r.exit_code == 0, r.output
    assert (tmp_path / "t.png").read_bytes().startswith(b"\x89PNG")
    assert (tmp_path / "t.pdf").read_bytes().startswith(b"%PDF")
    r = CliRunner().invoke(cli_mod.cli, ["viz"])
    assert r.output.startswith("digraph ssh_tun {")
    r = CliRunner().invoke(cli_mod.cli, ["viz", "-o", str(tmp_path / "t.xyz")])
    assert r.exit_code == 1 and "-T png|pdf|svg|dot" in r.output
