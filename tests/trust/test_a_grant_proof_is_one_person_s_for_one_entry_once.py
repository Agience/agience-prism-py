"""The proof's terms, held once for every co-signer: the person's own, for this one entry, inside
its minute, and good once."""
from __future__ import annotations

import time

from prism.trust import grant_proof, rules

ENTRY = {"kind": "grant", "grant_id": "g1", "grantee_id": "bob", "grantee_type": "user",
         "resource_id": "r1", "actions": ["read"], "effect": "allow", "state": "active",
         "expires_at": None, "target": None, "max_claims": None}


def _claims(**kw):
    now = time.time()
    out = {"sub": "ann", "aud": grant_proof.AUDIENCE, "token_type": grant_proof.TOKEN_TYPE,
           "entry_sha256": rules.body_digest(ENTRY), "jti": "j1", "iat": now,
           "exp": now + grant_proof.TTL_SECONDS}
    out.update(kw)
    return out


def _spender():
    spent = set()

    def spend(jti, exp):
        if jti in spent:
            return False
        spent.add(jti)
        return True
    return spend


def test_the_person_s_proof_for_this_entry_admits_it_once():
    spend = _spender()
    assert grant_proof.refusal(_claims(), actor="ann", entry=ENTRY, spend=spend) is None
    assert grant_proof.refusal(_claims(), actor="ann", entry=ENTRY, spend=spend) == \
        "the proof was already used"


def test_a_proof_for_another_entry_is_refused_and_not_spent():
    spend = _spender()
    other = dict(ENTRY, actions=["read", "share"])
    assert grant_proof.refusal(_claims(), actor="ann", entry=other, spend=spend) == \
        "the proof is for another entry"
    assert grant_proof.refusal(_claims(), actor="ann", entry=ENTRY, spend=spend) is None


def test_an_expired_or_long_lived_proof_is_refused():
    now = time.time()
    old = _claims(iat=now - 120, exp=now - 60)
    assert grant_proof.refusal(old, actor="ann", entry=ENTRY, spend=_spender()) == \
        "the proof has expired"
    long = _claims(iat=now, exp=now + 3600)
    assert grant_proof.refusal(long, actor="ann", entry=ENTRY, spend=_spender()) == \
        "the proof has expired"


def test_another_person_s_proof_or_another_token_is_refused():
    assert grant_proof.refusal(_claims(sub="bob"), actor="ann", entry=ENTRY,
                               spend=_spender()) == "the proof is another person's"
    assert grant_proof.refusal(_claims(token_type="access"), actor="ann", entry=ENTRY,
                               spend=_spender()) == "the token is not a grant proof"
    assert grant_proof.refusal(_claims(jti=""), actor="ann", entry=ENTRY,
                               spend=_spender()) == "the proof was already used"


def test_a_proof_issued_in_the_future_is_refused_and_not_spent():
    """A co-signer whose JWT library skips `iat` still refuses a future-dated proof (B-5101)."""
    spend = _spender()
    ahead = time.time() + grant_proof.IAT_LEEWAY_SECONDS + 30
    later = _claims(iat=ahead, exp=ahead + grant_proof.TTL_SECONDS)
    assert grant_proof.refusal(later, actor="ann", entry=ENTRY, spend=spend) == \
        "the proof is issued in the future"
    skew = time.time() + grant_proof.IAT_LEEWAY_SECONDS - 2
    assert grant_proof.refusal(_claims(iat=skew, exp=skew + grant_proof.TTL_SECONDS),
                               actor="ann", entry=ENTRY, spend=spend) is None
