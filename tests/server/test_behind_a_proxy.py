"""A server behind a proxy or tunnel answers its public host, and refuses any host it was not given."""
from __future__ import annotations

import pytest

pytest.importorskip("mcp", reason="the 'server' extra is not installed")
from starlette.testclient import TestClient                              # noqa: E402

from prism import create_server                                          # noqa: E402

_INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                    "clientInfo": {"name": "probe", "version": "0"}}}
_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def _initialize(allowed_hosts, host):
    mcp, server = create_server("probe", allowed_hosts=allowed_hosts)
    with TestClient(server.create_app(mcp), base_url=f"https://{host}") as client:
        return client.post("/mcp", json=_INIT, headers={**_HEADERS, "Host": host})


def test_the_public_host_is_answered():
    assert _initialize(["tools.example.com"], "tools.example.com").status_code == 200


def test_loopback_is_always_answered():
    assert _initialize([], "127.0.0.1:8000").status_code == 200


def test_a_host_not_given_is_refused():
    assert _initialize(["tools.example.com"], "evil.example.net").status_code == 421


def test_the_token_comes_from_agience_token(monkeypatch):
    monkeypatch.setenv("AGIENCE_TOKEN", "issued")
    _, server = create_server("probe")
    assert server.user_headers()["Authorization"] == "Bearer issued"
