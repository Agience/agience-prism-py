"""A permission slip records how the person confirmed it (Pharos architecture 57): by default a tap
in a signed-in session, which the issuer they signed in with signs against its published key; a
passkey with the person present; or biometric, the person verified on the device. The checker reads
the act from the signature, refuses a slip that claims more than its signature shows, and holds the
slip to what the request names it needs: an act at least that, and a tap's session no older."""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from prism.trust import slip

RP = "my.agience.test"


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def passkey_sign(s, key, flags=0x05):
    """What a browser's passkey returns for slip s: the assertion over its challenge."""
    auth = hashlib.sha256(RP.encode()).digest() + bytes([flags]) + (1).to_bytes(4, "big")
    client = json.dumps({"type": "webauthn.get", "challenge": slip.challenge(s),
                         "origin": "https://" + RP}).encode()
    sig = key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
    return slip.attach(s, "cred-1", _b64(auth), _b64(client), _b64(sig))


def _public(keys):
    """A person's passkey key by its credential, as their Origin publishes it."""
    pem = keys["alice"].public_key().public_bytes(serialization.Encoding.PEM,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
    return lambda who, credential: slip.published_keys(
        {"keys": [{"credential_id": "cred-1", "public_key_pem": pem.decode()}]})[credential]

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
LATER = (NOW + timedelta(hours=2)).isoformat()


@pytest.fixture
def keys():
    return {"alice": ec.generate_private_key(ec.SECP256R1())}


@pytest.fixture
def issuer():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwks(key, kid="origin-1"):
    n = key.public_key().public_numbers()
    b = lambda i: base64.urlsafe_b64encode(i.to_bytes((i.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()  # noqa: E731
    return {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": b(n.n), "e": b(n.e)}]}


def _asked():
    return slip.make("alice", "deployment", "release-1", ["invoke"], LATER,
                     does=slip.does("deploy", {"sha": "abc"}))


def test_a_tap_is_signed_by_the_issuer_and_checked_against_its_published_key(keys, issuer):
    tapped = slip.issue(_asked(), issuer, "origin-1", session_age=120)
    assert tapped["assurance"] == {"act": "tap", "session_age": 120}
    published = slip.issuer_keys(_jwks(issuer))
    assert slip.verify([tapped], _public(keys), RP, NOW, issuer_key_of=published)["grantee"] == "deployment"
    assert slip.allows([tapped], _public(keys), RP, "deployment", "invoke", "release-1", NOW,
                       request=slip.does("deploy", {"sha": "abc"}), issuer_key_of=published)
    with pytest.raises(slip.SlipRefused, match="issuer key"):
        slip.verify([tapped], _public(keys), RP, NOW)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(slip.SlipRefused, match="issuer's"):
        slip.verify([tapped], _public(keys), RP, NOW, issuer_key_of=slip.issuer_keys(_jwks(other)))
    with pytest.raises(slip.SlipRefused, match="issuer's"):
        slip.verify([{**tapped, "assurance": {"act": "tap", "session_age": 5}}], _public(keys), RP,
                    NOW, issuer_key_of=published)


def test_the_signature_shows_the_act_and_a_slip_claims_no_more(keys, issuer):
    published = slip.issuer_keys(_jwks(issuer))
    present = passkey_sign({**_asked(), "assurance": {"act": "passkey", "session_age": 0}}, keys["alice"], flags=0x01)
    slip.verify([present], _public(keys), RP, NOW, needs={"act": "passkey"})
    with pytest.raises(slip.SlipRefused, match="needs biometric"):
        slip.verify([present], _public(keys), RP, NOW, needs={"act": "biometric"})
    claims = passkey_sign({**_asked(), "assurance": {"act": "biometric", "session_age": 0}}, keys["alice"], flags=0x01)
    with pytest.raises(slip.SlipRefused, match="claims biometric"):
        slip.verify([claims], _public(keys), RP, NOW)
    verified = passkey_sign(_asked(), keys["alice"], flags=0x05)
    slip.verify([verified], _public(keys), RP, NOW, needs={"act": "biometric"})
    tapped = slip.issue(_asked(), issuer, "origin-1", session_age=60)
    with pytest.raises(slip.SlipRefused, match="needs passkey"):
        slip.verify([tapped], _public(keys), RP, NOW, issuer_key_of=published, needs={"act": "passkey"})


def test_a_request_bounds_the_age_of_the_session_a_tap_was_made_in(keys, issuer):
    published = slip.issuer_keys(_jwks(issuer))
    fresh = slip.issue(_asked(), issuer, "origin-1", session_age=60)
    stale = slip.issue(_asked(), issuer, "origin-1", session_age=86400)
    needs = {"act": "tap", "session_age": 3600}
    slip.verify([fresh], _public(keys), RP, NOW, issuer_key_of=published, needs=needs)
    with pytest.raises(slip.SlipRefused, match="at most 3600 s"):
        slip.verify([stale], _public(keys), RP, NOW, issuer_key_of=published, needs=needs)
    assert not slip.allows([stale], _public(keys), RP, "deployment", "invoke", "release-1", NOW,
                           request=slip.does("deploy", {"sha": "abc"}), issuer_key_of=published, needs=needs)


def test_a_tap_names_its_session_and_a_decline_and_a_revoke_are_taps_too(keys, issuer):
    published = slip.issuer_keys(_jwks(issuer))
    with pytest.raises(slip.SlipRefused, match="session's age"):
        slip.issue(_asked(), issuer, "origin-1", session_age=-1)
    tapped = slip.issue(_asked(), issuer, "origin-1", session_age=60)
    ended = slip.issue(slip.revoke(tapped), issuer, "origin-1", session_age=60)
    with pytest.raises(slip.SlipRefused, match="revoked"):
        slip.verify([tapped], _public(keys), RP, NOW, issuer_key_of=published, revokes=[ended])
    no = slip.issue(slip.declining(_asked()), issuer, "origin-1", session_age=60)
    assert slip.verify([no], _public(keys), RP, NOW, issuer_key_of=published)["actions"] == []
