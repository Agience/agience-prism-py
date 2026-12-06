"""An agent directory kept in memory: the `AgentDirectory` contract over two dicts.

It is a directory only, not a provider (it registers no kind), for tests and for any provider a
test stands up. `agents` maps each provider id to its record (which carries the owner), and
`credentials` maps each provider id to its keys by kid. Ids are minted once per ref and never reused.
"""
from __future__ import annotations

import uuid
from typing import Any, Dict, Mapping, Optional

from . import AgentRecord, DirectoryError


class MemoryDirectory:
    """The agent directory in a dict, read back through `agents`, `credentials` and `id_for`."""

    def __init__(self) -> None:
        self.agents: Dict[str, AgentRecord] = {}
        self.credentials: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self._by_ref: Dict[str, str] = {}

    def id_for(self, ref: str) -> Optional[str]:
        """The provider id kept for `ref`, or None."""
        return self._by_ref.get(ref)

    def put_agent(self, rec: AgentRecord) -> str:
        if not rec.ref:
            raise DirectoryError("an agent record needs its ref")
        aid = self._by_ref.get(rec.ref)
        if aid is None:
            aid = self._by_ref[rec.ref] = f"agent-{uuid.uuid4().hex}"
            self.credentials[aid] = {}
        self.agents[aid] = rec
        return aid

    def remove_agent(self, provider_agent_id: str) -> None:
        rec = self.agents.pop(provider_agent_id, None)
        self.credentials.pop(provider_agent_id, None)
        if rec is not None:
            self._by_ref.pop(rec.ref, None)

    def set_credential(self, provider_agent_id: str, jwk: Mapping[str, Any]) -> None:
        if provider_agent_id not in self.agents:
            raise DirectoryError(f"no agent {provider_agent_id!r}", status=404)
        kid = jwk.get("kid")
        if not kid:
            raise DirectoryError("a credential key needs its kid")
        self.credentials[provider_agent_id][str(kid)] = dict(jwk)

    def remove_credential(self, provider_agent_id: str, kid: str) -> None:
        self.credentials.get(provider_agent_id, {}).pop(kid, None)
