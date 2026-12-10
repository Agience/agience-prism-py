"""An agent authenticates with private_key_jwt and holds its token by DPoP
(`prism.trust.identity.agent_credentials`), against a fake issuer that speaks both standards.

The issuer takes the agent's client assertion and its proof at the token endpoint, and issues a
token bound to the agent's key (`cnf.jkt`). A service then takes that token only with a fresh proof
from the same key: replayed alone, with a used proof, or with another key's proof, it is refused."""
from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jose import jwt

from prism.trust.identity import ProviderError, provider_for
from prism.trust.identity.agent_credentials import (SeenProofs, client_assertion, dpop_proof,
                                                    jwk_thumbprint, public_jwk, require_bound,
                                                    verify_dpop_proof)

ISSUER = "https://issuer.test"
TOKEN_URL = ISSUER + "/oauth2/v1/token"
EDGE_URL = "https://mantle.test/auth/token"
CLIENT = "agent-0oa1"
AUDIENCE = "api://agience"


class FakeIssuer:
    """An issuer that registers a client's public key, authenticates it by private_key_jwt and binds
    what it issues to the key of the request's DPoP proof."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = {**public_jwk(self.key), "kid": "issuer-1", "alg": "RS256"}
        self.clients: dict = {}
        self.seen = SeenProofs()

    def register(self, client_id: str, jwk: dict) -> None:
        self.clients[client_id] = jwk

    def token(self, assertion: str, proof: str) -> str:
        claims = jwt.decode(assertion, self.clients[jwt.get_unverified_claims(assertion)["iss"]],
                            algorithms=["ES256", "RS256"], audience=TOKEN_URL)
        assert claims["iss"] == claims["sub"]
        jkt = verify_dpop_proof(proof, "POST", TOKEN_URL, seen=self.seen)
        now = int(time.time())
        pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        return jwt.encode({"iss": ISSUER, "sub": claims["sub"], "cid": claims["sub"], "aud": AUDIENCE,
                           "iat": now, "exp": now + 300, "cnf": {"jkt": jkt}},
                          pem, algorithm="RS256", headers={"kid": "issuer-1"})


@pytest.fixture
def world():
    issuer = FakeIssuer()
    agent_key = ec.generate_private_key(ec.SECP256R1())
    issuer.register(CLIENT, public_jwk(agent_key))
    # The org adapter, on the fake issuer's org authorization server: a client acting as itself
    # (`sub == cid`) is an agent.
    edge = provider_for({"provider": "org", "org": ISSUER, "authorization_server": "org",
                         "audience": AUDIENCE, "jwks": {"keys": [issuer.jwk]}})
    assert edge.issuer == ISSUER
    return issuer, agent_key, edge


def take_at_edge(edge, issuer_jwk: dict, token: str, proof, seen: SeenProofs) -> dict:
    """What a service does with an incoming token: check it, check the proof, check the binding."""
    claims = edge.decode(token, issuer_jwk, audience=AUDIENCE)
    jkt = verify_dpop_proof(proof, "POST", EDGE_URL, seen=seen, access_token=token) if proof else None
    require_bound(claims, jkt)
    return claims


def test_an_agent_gets_a_token_bound_to_its_key_and_the_edge_takes_it_with_a_proof(world):
    issuer, agent_key, edge = world
    token = issuer.token(client_assertion(agent_key, CLIENT, TOKEN_URL),
                         dpop_proof(agent_key, "POST", TOKEN_URL))
    assert jwt.get_unverified_claims(token)["cnf"]["jkt"] == jwk_thumbprint(public_jwk(agent_key))

    claims = take_at_edge(edge, issuer.jwk, token,
                          dpop_proof(agent_key, "POST", EDGE_URL, access_token=token), SeenProofs())
    assert edge.principal(claims).kind == "agent"


def test_a_replayed_token_without_its_proof_is_refused(world):
    issuer, agent_key, edge = world
    token = issuer.token(client_assertion(agent_key, CLIENT, TOKEN_URL),
                         dpop_proof(agent_key, "POST", TOKEN_URL))
    with pytest.raises(ProviderError, match="without its proof"):
        take_at_edge(edge, issuer.jwk, token, None, SeenProofs())


def test_a_used_proof_another_key_s_proof_and_another_request_s_proof_are_refused(world):
    issuer, agent_key, edge = world
    token = issuer.token(client_assertion(agent_key, CLIENT, TOKEN_URL),
                         dpop_proof(agent_key, "POST", TOKEN_URL))
    seen = SeenProofs()
    proof = dpop_proof(agent_key, "POST", EDGE_URL, access_token=token)
    take_at_edge(edge, issuer.jwk, token, proof, seen)
    with pytest.raises(ProviderError, match="used before"):
        take_at_edge(edge, issuer.jwk, token, proof, seen)

    thief = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(ProviderError, match="another key"):
        take_at_edge(edge, issuer.jwk, token, dpop_proof(thief, "POST", EDGE_URL, access_token=token), seen)
    with pytest.raises(ProviderError, match="another request"):
        take_at_edge(edge, issuer.jwk, token,
                     dpop_proof(agent_key, "GET", EDGE_URL, access_token=token), seen)
    with pytest.raises(ProviderError, match="another access token"):
        take_at_edge(edge, issuer.jwk, token,
                     dpop_proof(agent_key, "POST", EDGE_URL, access_token="other"), seen)


def test_a_proof_out_of_its_window_or_with_a_private_key_in_it_is_refused(world):
    _, agent_key, _ = world
    old = dpop_proof(agent_key, "POST", EDGE_URL, now=time.time() - 3600)
    with pytest.raises(ProviderError, match="time window"):
        verify_dpop_proof(old, "POST", EDGE_URL, seen=SeenProofs())

    pem = agent_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    leaky = {**public_jwk(agent_key), "d": "AAAA"}
    forged = jwt.encode({"htm": "POST", "htu": EDGE_URL, "iat": int(time.time()), "jti": "j1"}, pem,
                        algorithm="ES256", headers={"typ": "dpop+jwt", "jwk": leaky})
    with pytest.raises(ProviderError, match="only that"):
        verify_dpop_proof(forged, "POST", EDGE_URL, seen=SeenProofs())


def test_a_client_assertion_is_the_client_s_own_for_one_endpoint_and_a_minute(world):
    _, agent_key, _ = world
    a = client_assertion(agent_key, CLIENT, TOKEN_URL, kid="k1")
    claims = jwt.decode(a, public_jwk(agent_key), algorithms=["ES256"], audience=TOKEN_URL)
    assert claims["iss"] == claims["sub"] == CLIENT and claims["exp"] - claims["iat"] == 60
    assert jwt.get_unverified_header(a)["kid"] == "k1"
    assert client_assertion(agent_key, CLIENT, TOKEN_URL) != client_assertion(agent_key, CLIENT, TOKEN_URL)


def test_a_thumbprint_covers_the_key_s_own_members_in_order_and_nothing_else():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = public_jwk(k)
    assert jwk_thumbprint({**jwk, "kid": "x", "alg": "RS256"}) == jwk_thumbprint(dict(reversed(jwk.items())))
    with pytest.raises(ProviderError):
        jwk_thumbprint({"kty": "EC", "crv": "P-256", "x": "a"})


def test_a_token_bound_to_no_key_needs_no_proof():
    require_bound({"sub": "s"}, None)
