"""Server scaffold — spin up an Agience-integrated MCP server in a few lines.

    from prism import create_server

    mcp, server = create_server("agience-server-example", instructions="…")

    @mcp.tool(description="…")
    async def my_tool(...): ...

    app = server.create_app(mcp)   # ASGI app with delegation-token capture
"""

from __future__ import annotations

import os
from typing import Optional, Sequence, Tuple

from .. import config
from .auth import Server


def create_server(
    name: str,
    *,
    instructions: str = "",
    api_uri: Optional[str] = None,
    crystal_uri: Optional[str] = None,
    api_key: Optional[str] = None,
    allowed_hosts: Sequence[str] = (),
) -> Tuple[object, Server]:
    """Build a FastMCP server + an Agience :class:`Server` wired for delegation auth.

    ``api_uri`` defaults to the canonical ``$MANTLE_URI`` (§4); ``crystal_uri`` to
    ``$CRYSTAL_URI``; ``api_key`` to ``$AGIENCE_TOKEN``, the token Agience issues the server.

    ``allowed_hosts`` names the public ``Host`` values the server answers when it sits behind
    a proxy or tunnel (``"tools.example.com"``, or ``"tools.example.com:*"`` for any port).
    Loopback is always allowed, and every other ``Host`` is refused, which is the MCP
    library's DNS-rebinding protection. Returns ``(mcp, server)``: define tools on ``mcp``,
    then serve ``server.create_app(mcp)``.
    """
    from mcp.server.fastmcp import FastMCP  # lazy: importing this package needs no mcp

    server = Server(
        name,
        api_uri or config.mantle_uri(),
        crystal_uri=crystal_uri,
        api_key=api_key or os.getenv("AGIENCE_TOKEN"),
    )
    mcp = FastMCP(name, instructions=instructions,
                  transport_security=_transport_security(allowed_hosts))
    return mcp, server


_LOOPBACK = ("127.0.0.1:*", "localhost:*", "[::1]:*")


def _transport_security(allowed_hosts: Sequence[str]):
    """DNS-rebinding protection that answers loopback plus the named public hosts."""
    from mcp.server.transport_security import TransportSecuritySettings

    hosts = list(_LOOPBACK) + [h for h in allowed_hosts if h]
    origins = [f"{scheme}://{h}" for h in hosts for scheme in ("http", "https")]
    return TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                     allowed_hosts=hosts, allowed_origins=origins)
