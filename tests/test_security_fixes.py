"""Security-review regression: a FIFO planted as private state never blocks or is repaired."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

import fixture


@pytest.mark.platforms("linux")
@pytest.mark.parametrize("operation", ["load", "status", "remove", "read", "consent"])
def test_fifo_state_rejected_and_process_exits(tmp_path, operation):
    root = tmp_path / "isolated"
    root.mkdir(mode=0o700)
    for name in ("home", "hermes", "runtime", "tmp"):
        (root / name).mkdir(mode=0o700)
    home = root / "hermes"
    (home / "keepassxc").mkdir(mode=0o700)
    fifo = home / "keepassxc" / "association.json"
    os.mkfifo(fifo, 0o600)
    config = home / "keepassxc" / "env.json"
    config.write_text(__import__("json").dumps({**fixture.CFG, "timeout_seconds": .1}))
    config.chmod(0o600)
    # Explicit binding before the subprocess imports anything; no inherited GUI socket.
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(root / "home"),
           "XDG_RUNTIME_DIR": str(root / "runtime"), "TMPDIR": str(root / "tmp")}
    code = '''
import sys
from pathlib import Path
home = Path(sys.argv[2])
operation = sys.argv[1]
if operation == "load":
    from hermes_keepassxc import state
    from hermes_keepassxc.errors import KeePassError
    try:
        state.load(home)
    except KeePassError as exc:
        assert exc.category == "state"
    else:
        raise AssertionError("FIFO accepted")
else:
    from hermes_keepassxc.envhelper import main
    assert main([operation, "--home", str(home)]) == 2
print("rejected")
'''
    launcher = root / "probe.py"
    launcher.write_text(f"import sys\nsys.path.insert(0, {str(fixture.HELPER)!r})\n" + code)
    try:
        result = subprocess.run([sys.executable, "-I", "-B", str(launcher), operation, str(home)], env=env,
                                capture_output=True, text=True, timeout=3)
    except subprocess.TimeoutExpired:
        pytest.fail("FIFO operation prevented a bounded clean process exit")
    assert result.returncode == 0, result.stderr
    assert "rejected" in result.stdout
    assert "association.json" not in result.stdout + result.stderr  # fixed, sanitized errors
    assert fifo.exists() and fifo.is_fifo()  # no auto repair/removal
    assert Path(config).is_file()
