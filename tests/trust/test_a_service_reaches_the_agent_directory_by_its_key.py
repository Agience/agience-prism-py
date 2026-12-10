"""A service reaches the provider's agent directory with a client-credentials token, its client
proven by its own key, and keeps the token until a minute before it ends."""
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from jose import jwt

from prism.trust.identity import ProviderError, provider_for
from prism.trust.identity.agent_credentials import ClientCredentials


class _Endpoint:
    def __init__(self, answers):
        self.answers = list(answers)
        self.asked = []

    def __call__(self, url, fields):
        self.asked.append((url, dict(fields)))
        return self.answers.pop(0)


class _Clock:
    t = 1_000_000.0

    def __call__(self):
        return self.t


def _source(endpoint, clock=None):
    return ClientCredentials(endpoint, "https://idp.test/token", "svc-1",
                             ec.generate_private_key(ec.SECP256R1()), "agents.manage",
                             clock=clock or _Clock())


def test_the_grant_sends_a_signed_assertion_for_the_scope():
    endpoint = _Endpoint([(200, {"access_token": "t1", "expires_in": 3600})])
    assert _source(endpoint)() == "t1"
    url, fields = endpoint.asked[0]
    assert url == "https://idp.test/token"
    assert fields["grant_type"] == "client_credentials" and fields["scope"] == "agents.manage"
    claims = jwt.get_unverified_claims(fields["client_assertion"])
    assert claims["iss"] == claims["sub"] == "svc-1" and claims["aud"] == "https://idp.test/token"


def test_the_token_is_kept_until_a_minute_before_it_ends():
    clock = _Clock()
    endpoint = _Endpoint([(200, {"access_token": "t1", "expires_in": 600}),
                          (200, {"access_token": "t2", "expires_in": 600})])
    source = _source(endpoint, clock)
    assert source() == "t1"
    clock.t += 539
    assert source() == "t1" and len(endpoint.asked) == 1
    clock.t += 1
    assert source() == "t2" and len(endpoint.asked) == 2


def test_a_refused_grant_raises():
    with pytest.raises(ProviderError):
        _source(_Endpoint([(401, {"error": "invalid_client"})]))()


def test_an_org_names_its_token_endpoint_and_the_blocks_agent_scope():
    p = provider_for({"provider": "org", "org": "https://acme.idp.example", "authorization_server": "aus1",
                      "directory_scope": "agents.manage"})
    assert p.directory_grant() == ("https://acme.idp.example/oauth2/v1/token", "agents.manage")


def test_an_org_with_no_directory_scope_names_no_grant():
    assert provider_for({"provider": "org", "org": "https://acme.idp.example"}).directory_grant() is None


def test_a_provider_with_no_directory_names_no_grant():
    assert provider_for({"provider": "oidc", "issuer": "https://idp.test"}).directory_grant() is None
