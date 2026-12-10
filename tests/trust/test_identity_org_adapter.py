"""The org adapter (`prism.trust.identity.org`): one config block names an org's authorization
server, and its tokens map to people and agents through the shared contract."""
from __future__ import annotations

import pytest

from prism.trust.identity import Capability, ProviderError, provider_for


def test_the_vendor_block_names_its_org_and_authorization_server():
    p = provider_for({"provider": "org", "org": "https://acme.idp.example", "audience": "api://agience"})
    assert p.issuer == "https://acme.idp.example/oauth2/default" and p.audience == "api://agience"
    assert provider_for({"provider": "org", "org": "https://acme.idp.example/",
                         "authorization_server": "aus1"}).issuer == "https://acme.idp.example/oauth2/aus1"
    assert provider_for({"provider": "org", "org": "https://acme.idp.example",
                         "authorization_server": "org"}).issuer == "https://acme.idp.example"
    assert p.discovery_url() == "https://acme.idp.example/oauth2/default/.well-known/openid-configuration"
    with pytest.raises(ProviderError):
        provider_for({"provider": "org", "org": "acme.idp.example"})


def test_the_adapter_offers_the_standards_its_provider_speaks():
    p = provider_for({"provider": "org", "org": "https://acme.idp.example"})
    assert all(p.offers(c) for c in (Capability.SCIM, Capability.ID_JAG, Capability.CIBA, Capability.DPOP,
                                     Capability.SHARED_SIGNALS))


def test_a_client_acting_as_itself_is_an_agent_and_groups_come_from_the_groups_claim():
    p = provider_for({"provider": "org", "org": "https://acme.idp.example"})
    assert p.principal({"iss": p.issuer, "sub": "0oa1", "cid": "0oa1"}).kind == "agent"
    who = p.principal({"iss": p.issuer, "sub": "00u1", "cid": "0oa1", "groups": "admins"})
    assert who.kind == "person" and who.groups == ("admins",)


def test_an_access_token_and_a_sign_in_name_the_same_person():
    """An access token's `sub` is the sign-in name and its `uid` the user id, which is an ID
    token's `sub`: both map to one principal."""
    p = provider_for({"provider": "org", "org": "https://acme.idp.example"})
    access = p.principal({"iss": p.issuer, "sub": "pat@acme.example", "uid": "00u1", "cid": "0oa1"})
    signed_in = p.principal({"iss": p.issuer, "sub": "00u1"})
    assert access.subject == signed_in.subject == "00u1" and access.user_id == signed_in.user_id
    assert access.kind == "person"
