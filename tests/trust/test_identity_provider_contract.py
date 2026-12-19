"""One identity-provider contract (`prism.trust.identity`), three providers, one way to use them.

A service checks a token and maps its principal through the contract, never a provider's own
library: the same block shape for each, capability flags named by open standard, and a user id
that is the same uuid5 of (tenant, subject) everywhere.
"""
from __future__ import annotations

import ast
import time
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import jwk, jwt

from prism.trust import identity as I
from prism.trust.identity import Capability, ProviderError, provider_for

SRC = Path(I.__file__).resolve().parents[2]          # src/prism


@pytest.fixture(scope="module")
def keypair():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()).decode()
    pub = jwk.construct(k.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
                        "RS256").to_dict()
    return pem, {**pub, "kid": "k1"}


def _token(pem, **claims):
    now = int(time.time())
    return jwt.encode({"iat": now, "exp": now + 300, **claims}, pem, algorithm="RS256", headers={"kid": "k1"})


# ── the factory and the block ────────────────────────────────────────────────────────────────────

def test_each_kind_is_built_from_its_block_and_an_unknown_one_is_refused():
    assert {"oidc", "origin"} < set(I.known_kinds())
    assert provider_for({"issuer": "https://idp.example"}).kind == "oidc"
    assert provider_for({"provider": "origin", "issuer": "https://origin.example"}).kind == "origin"
    with pytest.raises(ProviderError, match="unknown identity provider"):
        provider_for({"provider": "nope", "issuer": "https://x.example"})
    with pytest.raises(ProviderError, match="issuer"):
        provider_for({"provider": "oidc"})


def test_capabilities_are_flags_by_standard():
    generic = provider_for({"issuer": "https://idp.example", "capabilities": ["token_exchange"]})
    assert generic.offers(Capability.DISCOVERY) and generic.offers(Capability.TOKEN_EXCHANGE)
    assert not generic.offers(Capability.SCIM) and not generic.offers(Capability.GROUPS)
    assert provider_for({"issuer": "https://idp.example", "groups_claim": "roles"}).offers(Capability.GROUPS)
    origin = provider_for({"provider": "origin", "issuer": "https://o.example"})
    assert origin.offers(Capability.TOKEN_EXCHANGE) and not origin.offers(Capability.SCIM)
    with pytest.raises(ValueError, match="unknown identity capability"):
        Capability.parse(["teleport"])


# ── tokens and principals ───────────────────────────────────────────────────────────────────────

def test_a_valid_token_decodes_and_names_a_stable_principal(keypair):
    pem, pub = keypair
    p = provider_for({"issuer": "https://idp.example", "audience": "agience", "groups_claim": "groups"})
    claims = p.decode(_token(pem, iss="https://idp.example", aud="agience", sub="u1", groups=["b", "a"]), pub)
    who = p.principal(claims)
    assert who.subject == "u1" and who.kind == "person" and who.groups == ("a", "b")
    # The id every service derives: uuid5 of (tenant, subject) in the fixed namespace.
    assert who.user_id == str(uuid.uuid5(uuid.UUID("a9c1e0de-1d9f-4e7a-8b2c-9f0e1d2c3b4a"),
                                         "https://idp.example\nu1"))


def test_a_pinned_namespace_keys_the_tenant_so_two_issuers_never_share_a_user(keypair):
    a = provider_for({"issuer": "https://a.example", "namespace": "acme"})
    b = provider_for({"issuer": "https://b.example"})
    ua = a.principal({"iss": "https://a.example", "sub": "same"})
    ub = b.principal({"iss": "https://b.example", "sub": "same"})
    assert ua.tenant == "acme" and ua.user_id != ub.user_id
    assert a.principal({"iss": "https://b.example", "sub": "same"}) is None, "another issuer's claims"
    assert a.principal({"iss": "https://a.example"}) is None, "no subject"


@pytest.mark.parametrize("change", ["wrong_aud", "wrong_iss", "expired"])
def test_a_token_for_another_audience_issuer_or_time_is_refused(keypair, change):
    pem, pub = keypair
    p = provider_for({"issuer": "https://idp.example", "audience": "agience"})
    claims = {"iss": "https://idp.example", "aud": "agience", "sub": "u1"}
    if change == "wrong_aud":
        claims["aud"] = "someone-else"
    elif change == "wrong_iss":
        claims["iss"] = "https://evil.example"
    else:
        claims["exp"] = int(time.time()) - 60
    with pytest.raises(Exception):
        p.decode(_token(pem, **claims), pub)


def test_a_caller_that_checks_the_audience_itself_may_skip_it(keypair):
    pem, pub = keypair
    p = provider_for({"provider": "origin", "issuer": "https://o.example"})
    claims = p.decode(_token(pem, iss="https://o.example", aud="chorus", sub="u1"), pub, verify_aud=False)
    assert claims["aud"] == "chorus"


def test_each_provider_reads_an_agent_its_own_way():
    origin = provider_for({"provider": "origin", "issuer": "https://o.example"})
    assert origin.principal({"iss": "https://o.example", "sub": "s", "principal_type": "service"}).kind == "agent"
    assert origin.principal({"iss": "https://o.example", "sub": "u", "principal_type": "delegation"}).kind == "person"
    generic = provider_for({"issuer": "https://idp.example"})
    assert generic.principal({"iss": "https://idp.example", "sub": "s", "principal_type": "service"}).kind == "person"


# ── no vendor outside its adapter ────────────────────────────────────────────────────────────────

#: The kinds that name a standard or a role rather than a provider: any OIDC issuer, Origin itself, and
#: an organization's provider (an org with authorization servers and a management API).
GENERIC_KINDS = ("oidc", "origin", "org")


def test_each_adapter_is_named_only_in_its_own_module_and_imports_no_vendor_library():
    """Every kind is its module's name. An adapter for one provider (any kind but the generic ones) is
    named in no other module of prism, and no module imports a library by an adapter's name."""
    for kind in I.known_kinds():
        assert (SRC / "trust" / "identity" / f"{kind}.py").exists(), kind
    adapters = [k for k in I.known_kinds() if k not in GENERIC_KINDS]
    for kind in adapters:
        own = SRC / "trust" / "identity" / f"{kind}.py"
        assert own.exists(), kind
        named = [p for p in SRC.rglob("*.py") if p != own and kind in p.read_text(encoding="utf-8").lower()]
        assert not named, (kind, named)
    for p in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            mods = ([a.name for a in node.names] if isinstance(node, ast.Import)
                    else [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else [])
            assert not any(m.split(".")[0].startswith(tuple(adapters)) for m in mods), (p, mods)


def test_a_key_is_built_once_and_reused_for_each_token_it_checks(keypair, monkeypatch):
    """Building an RSA key from its JWK cost 13% of a store's CPU when it ran on every request: decode
    builds a key once per key and algorithm, and a rotated key is built anew."""
    from jose import jwk as J
    from jose.backends.base import Key

    pem, pub = keypair
    tokens = {sub: _token(pem, iss="https://idp.example", aud="agience", sub=sub) for sub in ("u1", "u2", "u3")}
    built = []
    real = J.construct

    def counting(key, alg=None):  # counts only decode's builds: the tokens are signed before it is in place
        if not isinstance(key, Key):
            built.append(alg)
        return real(key, alg)
    monkeypatch.setattr(J, "construct", counting)
    I._BUILT.clear()
    p = provider_for({"issuer": "https://idp.example", "audience": "agience"})
    for sub, token in tokens.items():
        assert p.decode(token, pub)["sub"] == sub
    assert built == ["RS256"], "one build for three requests"
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rotated = {**real(other.public_key().public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
                      "RS256").to_dict(), "kid": "k1"}
    with pytest.raises(Exception):
        p.decode(tokens["u1"], rotated)
    assert len(built) == 2, "a rotated key is built anew, and the old token fails against it"
