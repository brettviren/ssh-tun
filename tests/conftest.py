import signal
import subprocess
from pathlib import Path

import pytest

from ssh_tun import ssh, units

EXAMPLE = Path(__file__).parent.parent / "examples" / "config.toml"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """Keep every test away from the real config, runtime dir, units and ssh config."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("SSH_TUN_UNIT_DIR", str(tmp_path / "units"))
    monkeypatch.setenv("SSH_TUN_CONFIG", str(tmp_path / "config.toml"))
    monkeypatch.setenv("SSH_TUN_HOST", "haiku")
    (tmp_path / "run").mkdir()
    saved = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT, signal.SIGUSR1)}
    ssh.version.cache_clear()
    yield
    for s, h in saved.items():
        signal.signal(s, h)


def example_text(tmp_path: Path) -> str:
    """The example config, with its generated ssh aliases going to tmp_path."""
    return f'[settings]\nssh_include = "{tmp_path}/ssh/config.ssh-tun"\n\n' + EXAMPLE.read_text()


class FakeSystemctl(units.Systemctl):
    def __init__(self, session: bool = False):
        self.calls: list[tuple] = []
        self.active: set[str] = set()
        self.enabled: set[str] = set()
        self.session = session

    def run(self, *args):
        self.calls.append(args)
        cmd, rest = args[0], [a for a in args[1:] if not a.startswith("-")]
        out, rc = "", 0
        if cmd in ("start", "restart"):
            self.active.update(rest)
        elif cmd == "stop":
            self.active.difference_update(rest)
        elif cmd == "enable":
            self.enabled.update(rest)
            if "--now" in args:
                self.active.update(rest)
        elif cmd == "disable":
            self.enabled.difference_update(rest)
            if "--now" in args:
                self.active.difference_update(rest)
        elif cmd == "is-active":
            rc = 0 if (rest[0] in self.active or rest[0] == "graphical-session.target" and self.session) else 3
        elif cmd == "show":
            blocks = []
            for u in rest[1:]:  # after the -p value
                exists = (units.unit_dir() / u).exists()
                blocks.append(f"Id={u}\nLoadState={'loaded' if exists else 'not-found'}\n"
                              f"ActiveState={'active' if u in self.active else 'inactive'}\n"
                              f"UnitFileState={'enabled' if u in self.enabled else 'disabled'}\nMainPID=0")
            out = "\n\n".join(blocks) + "\n"
        return subprocess.CompletedProcess(args, rc, out, "")

    def commands(self, verb):
        return [c for c in self.calls if c[0] == verb]
