"""An agent directory (`prism.trust.identity.AgentDirectory`) keeps a provider's agents in step with
Agience's: one agent per ref, owned by its person, updated, removed and given keys with it. The
memory directory keeps it in a dict."""
from __future__ import annotations

import pytest

from prism.trust.identity import AgentDirectory, AgentRecord, Capability, DirectoryError, provider_for
from prism.trust.identity.memory import MemoryDirectory

JWK = {"kty": "RSA", "kid": "k1", "n": "abc", "e": "AQAB"}


# ── the memory directory ─────────────────────────────────────────────────────────────────────────

def test_the_memory_directory_keeps_one_agent_per_ref():
    d = MemoryDirectory()
    assert isinstance(d, AgentDirectory)
    aid = d.put_agent(AgentRecord(ref="art-1", name="Scout", owner_subject="00u1"))
    again = d.put_agent(AgentRecord(ref="art-1", name="Scout II", owner_subject="00u1"))
    assert again == aid and len(d.agents) == 1
    assert d.agents[aid].name == "Scout II" and d.agents[aid].owner_subject == "00u1"
    assert d.id_for("art-1") == aid
    other = d.put_agent(AgentRecord(ref="art-2", name="Other", owner_subject="00u2"))
    assert other != aid and len(d.agents) == 2


def test_the_memory_directory_removes_an_agent_and_an_absent_one_is_fine():
    d = MemoryDirectory()
    aid = d.put_agent(AgentRecord(ref="art-1", name="Scout", owner_subject="00u1"))
    d.remove_agent(aid)
    assert aid not in d.agents and d.id_for("art-1") is None
    d.remove_agent(aid)
    d.remove_agent("never-was")


def test_the_memory_directory_keeps_keys_by_kid():
    d = MemoryDirectory()
    aid = d.put_agent(AgentRecord(ref="art-1", name="Scout", owner_subject="00u1"))
    d.set_credential(aid, JWK)
    d.set_credential(aid, {**JWK, "kid": "k2"})
    assert set(d.credentials[aid]) == {"k1", "k2"}
    d.remove_credential(aid, "k1")
    d.remove_credential(aid, "k1")
    assert set(d.credentials[aid]) == {"k2"}
    with pytest.raises(DirectoryError):
        d.set_credential("never-was", JWK)
    with pytest.raises(DirectoryError):
        d.set_credential(aid, {"kty": "RSA"})


# ── who offers a directory ───────────────────────────────────────────────────────────────────────

def test_only_a_provider_that_offers_a_directory_returns_one():
    for cfg in ({"provider": "origin", "issuer": "https://o.example"}, {"issuer": "https://idp.example"}):
        p = provider_for(cfg)
        assert not p.offers(Capability.AGENT_DIRECTORY)
        assert p.directory(lambda *a, **k: (200, None), token=lambda: "tok") is None


def test_a_generic_provider_that_lists_the_agent_directory_does_not_claim_it():
    from prism.trust.identity import Capability, provider_for

    p = provider_for({"provider": "oidc", "issuer": "https://idp.example.test", "audience": "agience",
                      "capabilities": ["agent_directory"]})
    assert not p.offers(Capability.AGENT_DIRECTORY)
    assert p.directory() is None
