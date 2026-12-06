"""The person's proof for a change to reach sent by a node: what makes the change theirs.

A token a node holds may not change who has access. A grant change a node sends carries instead a
proof the person asked for in their own session: a short token their identity issuer signs for that
one entry. It names the person (`sub`), the authority as its audience, the entry's canonical digest
(`entry_sha256`, `rules.body_digest`), and a `jti`. It lives at most `TTL_SECONDS` and is spent on
first use.

Each co-signer verifies the token's signature with its own library and trusted keys, then asks
`refusal` about the claims, so every co-signer admits a proof on the same terms.
"""
from __future__ import annotations

import time
from typing import Callable, Optional

from prism.trust.rules import body_digest

AUDIENCE = "authority"
TOKEN_TYPE = "grant_proof"
TTL_SECONDS = 60
#: How far ahead of this clock a proof's `iat` may be, for clock skew: a proof issued later than
#: that is refused whatever the verifier's JWT library checks, so every co-signer admits on the same
#: terms.
IAT_LEEWAY_SECONDS = 5


def refusal(claims: dict, *, actor: str, entry: dict,
            spend: Callable[[str, float], bool], now: Optional[float] = None) -> Optional[str]:
    """Why these verified claims do not prove `entry` for `actor`, or None when they do.
    `spend(jti, exp)` records the proof's `jti` and answers False when it was already spent; it
    is called last, so a proof is spent only when everything else holds."""
    now = time.time() if now is None else now
    exp, iat, jti = claims.get("exp"), claims.get("iat"), claims.get("jti")
    if claims.get("token_type") != TOKEN_TYPE:
        return "the token is not a grant proof"
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (exp, iat)):
        return "the proof has no lifetime"
    if exp - iat > TTL_SECONDS + 1 or now > exp:
        return "the proof has expired"
    if iat > now + IAT_LEEWAY_SECONDS:
        return "the proof is issued in the future"
    if str(claims.get("sub")) != str(actor):
        return "the proof is another person's"
    if claims.get("entry_sha256") != body_digest(entry):
        return "the proof is for another entry"
    if not isinstance(jti, str) or not jti or not spend(jti, float(exp)):
        return "the proof was already used"
    return None
