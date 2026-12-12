"""
The demo server's startup banner must name the port it bound.

`demo/demo_server.py` printed the *requested* port. With `--port 0` — the way you
start a throwaway server when 8874 is taken — that is `http://127.0.0.1:0/`, an
address nothing can connect to, while the port the kernel actually chose is never
printed anywhere. The socket is already bound by the time the banner runs, so the
realized port is sitting in `server_address`; this pins that it is the one used.

Third and fourth occurrences of one bug: the MCP gateway hit it with `bind_port=0`,
injectiond hit it again, and these two were still carrying it.
"""

from __future__ import annotations

import importlib.util
import socket
import sys
import threading
from pathlib import Path

import pytest

_DEMO = Path(__file__).resolve().parent.parent / "demo" / "demo_server.py"


def _load_demo_server():
    """
    Import demo/demo_server.py by path — `demo/` is linted but not a package, so
    there is nothing importable by name.
    """
    if not _DEMO.exists():
        pytest.skip(f"{_DEMO} not present")
    spec = importlib.util.spec_from_file_location("_jataayu_demo_server", _DEMO)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(spec.name, None)
    return mod


def test_banner_reports_the_bound_port_when_asked_to_pick_one(monkeypatch, capsys):
    mod = _load_demo_server()

    started = threading.Event()
    captured: dict[str, int] = {}

    class _OneShotServer(mod.ThreadingHTTPServer):
        """Bind for real — that is the behaviour under test — then stop at once."""

        def serve_forever(self, poll_interval: float = 0.5) -> None:  # noqa: ARG002
            captured["bound"] = self.server_address[1]
            started.set()
            self.server_close()

    monkeypatch.setattr(mod, "ThreadingHTTPServer", _OneShotServer)
    monkeypatch.setattr(
        "sys.argv",
        ["demo_server.py", "--host", "127.0.0.1", "--port", "0"],
    )

    mod.main()

    assert started.is_set(), "server never reached serve_forever"
    bound = captured["bound"]
    assert bound != 0, "the kernel always picks a nonzero port"

    out = capsys.readouterr().out
    assert f"http://127.0.0.1:{bound}/" in out, out
    # The defect, stated as the assertion that catches it.
    assert "http://127.0.0.1:0/" not in out, f"banner advertises the requested port: {out}"


def test_banner_still_reports_an_explicitly_chosen_port(monkeypatch, capsys):
    """
    Anti-over-correction: reading the bound port must not change what is printed
    for the normal case, where the requested and bound ports are the same.
    """
    mod = _load_demo_server()

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    class _OneShotServer(mod.ThreadingHTTPServer):
        def serve_forever(self, poll_interval: float = 0.5) -> None:  # noqa: ARG002
            self.server_close()

    monkeypatch.setattr(mod, "ThreadingHTTPServer", _OneShotServer)
    monkeypatch.setattr(
        "sys.argv",
        ["demo_server.py", "--host", "127.0.0.1", "--port", str(port)],
    )

    mod.main()

    assert f"http://127.0.0.1:{port}/" in capsys.readouterr().out
