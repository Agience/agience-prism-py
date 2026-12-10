"""A provider that offers Shared Signals sends a Security Event Token when a person's session ends or a
credential of theirs changes; `session_revoked` and `credential_changed` read who, when and what from
it, through the contract, for any such provider."""
from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import jwk, jwt

from prism.trust.identity import (CREDENTIAL_CHANGE, SESSION_REVOKED, CredentialChanged, SessionRevoked,
                                  provider_for)

ISS = "https://idp.example"


@pytest.fixture(scope="module")
def keypair():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()).decode()
    pub = jwk.construct(k.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
                        "RS256").to_dict()
    return pem, {**pub, "kid": "k1"}


def _provider(**extra):
    return provider_for({"issuer": ISS, "audience": "agience", "capabilities": ["shared_signals"], **extra})


def _set(pem, event, **claims):
    body = {"iss": ISS, "aud": "agience", "iat": int(time.time()), "jti": "e1",
            "events": {SESSION_REVOKED: event}, **claims}
    return jwt.encode(body, pem, algorithm="RS256", headers={"kid": "k1", "typ": "secevent+jwt"})


def test_a_session_revoked_event_names_its_subject_and_time(keypair):
    pem, pub = keypair
    token = _set(pem, {"subject": {"format": "iss_sub", "iss": ISS, "sub": "00u1"},
                       "event_timestamp": 1765000000})
    assert _provider().session_revoked(token, pub) == SessionRevoked(subject="00u1", at=1765000000.0)


def test_complex_and_opaque_subjects_are_read_and_the_time_defaults_to_iat(keypair):
    pem, pub = keypair
    token = _set(pem, {"subject": {"user": {"format": "opaque", "id": "00u2"}}}, iat=1765000100)
    assert _provider().session_revoked(token, pub) == SessionRevoked(subject="00u2", at=1765000100.0)


def test_another_issuers_subject_or_another_event_names_no_one(keypair):
    pem, pub = keypair
    other = _set(pem, {"subject": {"format": "iss_sub", "iss": "https://elsewhere", "sub": "x"}})
    assert _provider().session_revoked(other, pub) is None
    body = {"iss": ISS, "aud": "agience", "iat": int(time.time()),
            "events": {"https://schemas.openid.net/secevent/caep/event-type/credential-change": {}}}
    changed = jwt.encode(body, pem, algorithm="RS256", headers={"kid": "k1"})
    assert _provider().session_revoked(changed, pub) is None


def test_a_provider_without_shared_signals_reads_none_and_a_forged_token_raises(keypair):
    pem, pub = keypair
    token = _set(pem, {"subject": {"format": "iss_sub", "iss": ISS, "sub": "00u1"}})
    assert provider_for({"issuer": ISS, "audience": "agience"}).session_revoked(token, pub) is None
    forger = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    with pytest.raises(Exception):
        _provider().session_revoked(_set(forger, {"subject": {"format": "opaque", "id": "00u1"}}), pub)


# -- credential change ----------------------------------------------------------------------------

def _change(pem, event, **claims):
    body = {"iss": ISS, "aud": "agience", "iat": int(time.time()), "jti": "e2",
            "events": {CREDENTIAL_CHANGE: event}, **claims}
    return jwt.encode(body, pem, algorithm="RS256", headers={"kid": "k1", "typ": "secevent+jwt"})


def test_a_credential_change_names_its_subject_time_and_change(keypair):
    pem, pub = keypair
    token = _change(pem, {"subject": {"format": "iss_sub", "iss": ISS, "sub": "00u3"},
                          "credential_type": "password", "change_type": "update",
                          "event_timestamp": 1765000200})
    assert _provider().credential_changed(token, pub) == CredentialChanged(
        subject="00u3", at=1765000200.0, credential_type="password", change_type="update")


def test_each_reader_reads_only_its_own_event(keypair):
    pem, pub = keypair
    revoked = _set(pem, {"subject": {"format": "opaque", "id": "00u4"}})
    changed = _change(pem, {"subject": {"format": "opaque", "id": "00u4"}}, iat=1765000300)
    assert _provider().credential_changed(revoked, pub) is None
    assert _provider().credential_changed(changed, pub) == CredentialChanged(subject="00u4", at=1765000300.0)
    assert _provider().session_revoked(changed, pub) is None


def test_a_credential_change_from_another_issuer_or_a_forger_is_refused(keypair):
    pem, pub = keypair
    other = _change(pem, {"subject": {"format": "iss_sub", "iss": "https://elsewhere", "sub": "x"}})
    assert _provider().credential_changed(other, pub) is None
    forger = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    with pytest.raises(Exception):
        _provider().credential_changed(_change(forger, {"subject": {"format": "opaque", "id": "00u1"}}), pub)
