"""An agent directory (`prism.trust.identity.AgentDirectory`) keeps a provider's agents in step with
Agience's: one agent per ref, owned by its person, updated, removed and given keys with it. The
memory directory keeps it in a dict; the org adapter's runs against a stub transport here."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from prism.trust.identity import (AgentDirectory, AgentRecord, Capability, DirectoryError, ProviderError,
                                  provider_for)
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
    assert d.find("art-1") == aid
    other = d.put_agent(AgentRecord(ref="art-2", name="Other", owner_subject="00u2"))
    assert other != aid and len(d.agents) == 2


def test_the_memory_directory_removes_an_agent_and_an_absent_one_is_fine():
    d = MemoryDirectory()
    aid = d.put_agent(AgentRecord(ref="art-1", name="Scout", owner_subject="00u1"))
    d.remove_agent(aid)
    assert aid not in d.agents and d.find("art-1") is None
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


# ── the org adapter's directory, against a stub transport ───────────────────────────────────────

class StubOrg:
    """A transport that records each request and answers like a small agents API."""

    def __init__(self, fail: Optional[int] = None):
        self.requests: List[Tuple[str, str, Dict[str, str], Any]] = []
        self.agents: Dict[str, Dict[str, Any]] = {}
        self.keys: Dict[str, Dict[str, Any]] = {}
        self.fail = fail

    def __call__(self, method, url, *, headers=None, json=None):
        self.requests.append((method, url, dict(headers or {}), json))
        if self.fail:
            return self.fail, {"errorSummary": "boom"}
        parts = urlsplit(url)
        path = unquote(parts.path)
        base = "/workload-principals/api/v1/ai-agents"
        rest = path[len(base):].strip("/").split("/") if path.startswith(base) else None
        if rest is None:
            return 404, None
        if rest == [""] and method == "GET":
            want = parse_qs(parts.query)["filter"][0]
            return 200, [a for a in self.agents.values() if f'"{a["profile"]["externalId"]}"' in want]
        if rest == [""] and method == "POST":
            aid = f"wlp{len(self.agents) + 1}"
            self.agents[aid] = {**json, "id": aid}
            return 201, self.agents[aid]
        aid = rest[0]
        if len(rest) == 1:
            if aid not in self.agents:
                return 404, None
            if method == "PUT":
                self.agents[aid] = {**json, "id": aid}
                return 200, self.agents[aid]
            if method == "DELETE":
                del self.agents[aid]
                return 204, None
        if rest[1:3] == ["credentials", "jwks"]:
            if method == "POST":
                self.keys[json["kid"]] = json
                return 201, json
            if method == "DELETE":
                return (204, None) if self.keys.pop(rest[3], None) else (404, None)
        return 405, None

    def calls(self):
        return [(m, unquote(urlsplit(u).path)) for m, u, _, _ in self.requests]


def _directory(org: StubOrg):
    p = provider_for({"provider": "org", "org": "https://acme.idp.example"})
    return p.directory(org, token=lambda: "tok")


def test_putting_the_same_ref_twice_creates_once_then_updates():
    org = StubOrg()
    d = _directory(org)
    assert isinstance(d, AgentDirectory)
    aid = d.put_agent(AgentRecord(ref="art-1", name="Scout", owner_subject="00u1", description="finds"))
    again = d.put_agent(AgentRecord(ref="art-1", name="Scout II", owner_subject="00u1"))
    assert again == aid and len(org.agents) == 1
    assert [m for m, _ in org.calls()] == ["GET", "POST", "GET", "PUT"]
    assert org.calls()[3][1].endswith(f"/ai-agents/{aid}")
    kept = org.agents[aid]
    assert kept["profile"]["name"] == "Scout II" and kept["profile"]["externalId"] == "art-1"
    assert kept["owners"] == [{"type": "USER", "id": "00u1"}]
    assert all(u.startswith("https://acme.idp.example/") for _, u, _, _ in org.requests)
    assert all(h["Authorization"] == "Bearer tok" for _, _, h, _ in org.requests)


def test_the_created_agent_carries_its_owner():
    org = StubOrg()
    _directory(org).put_agent(AgentRecord(ref="art-9", name="Helper", owner_subject="00u7"))
    method, _, _, body = org.requests[1]
    assert method == "POST" and body["owners"] == [{"type": "USER", "id": "00u7"}]
    assert body["profile"]["externalId"] == "art-9"


def test_removing_an_agent_sends_a_delete_and_an_absent_one_is_fine():
    org = StubOrg()
    d = _directory(org)
    aid = d.put_agent(AgentRecord(ref="art-1", name="Scout", owner_subject="00u1"))
    d.remove_agent(aid)
    assert org.calls()[-1] == ("DELETE", f"/workload-principals/api/v1/ai-agents/{aid}") and not org.agents
    d.remove_agent(aid)                     # 404: already gone


def test_keys_are_added_and_removed_on_the_agent():
    org = StubOrg()
    d = _directory(org)
    aid = d.put_agent(AgentRecord(ref="art-1", name="Scout", owner_subject="00u1"))
    d.set_credential(aid, JWK)
    assert org.calls()[-1] == ("POST", f"/workload-principals/api/v1/ai-agents/{aid}/credentials/jwks")
    assert org.requests[-1][3] == JWK
    d.remove_credential(aid, "k1")
    assert org.calls()[-1] == ("DELETE", f"/workload-principals/api/v1/ai-agents/{aid}/credentials/jwks/k1")
    d.remove_credential(aid, "k1")          # 404: already gone
    with pytest.raises(DirectoryError):
        d.set_credential(aid, {"kty": "RSA"})


def test_a_failing_org_raises_a_directory_error():
    d = _directory(StubOrg(fail=500))
    with pytest.raises(DirectoryError) as e:
        d.put_agent(AgentRecord(ref="art-1", name="Scout", owner_subject="00u1"))
    assert e.value.status == 500
    for call in (lambda: d.remove_agent("wlp1"), lambda: d.set_credential("wlp1", JWK),
                 lambda: d.remove_credential("wlp1", "k1")):
        with pytest.raises(DirectoryError):
            call()


def test_the_org_directory_needs_a_transport_and_a_token():
    p = provider_for({"provider": "org", "org": "https://acme.idp.example"})
    with pytest.raises(ProviderError):
        p.directory()
    with pytest.raises(ProviderError):
        p.directory(StubOrg())


# ── who offers a directory ───────────────────────────────────────────────────────────────────────

def test_only_a_provider_that_offers_a_directory_returns_one():
    org = provider_for({"provider": "org", "org": "https://acme.idp.example"})
    assert org.offers(Capability.AGENT_DIRECTORY)
    for cfg in ({"provider": "origin", "issuer": "https://o.example"}, {"issuer": "https://idp.example"}):
        p = provider_for(cfg)
        assert not p.offers(Capability.AGENT_DIRECTORY)
        assert p.directory(StubOrg(), token=lambda: "tok") is None


def test_a_generic_provider_that_lists_the_agent_directory_does_not_claim_it():
    from prism.trust.identity import Capability, provider_for

    p = provider_for({"provider": "oidc", "issuer": "https://idp.example.test", "audience": "agience",
                      "capabilities": ["agent_directory"]})
    assert not p.offers(Capability.AGENT_DIRECTORY)
    assert p.directory() is None
