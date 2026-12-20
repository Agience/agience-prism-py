"""A permission slip: a person's signed statement of what someone may do, on what, until when and how
often, checked by whoever acts on it with nothing but the signers' public keys.

An approval is a slip. The person who approves signs it with their own key; anyone holding it
checks that signature offline, before acting, and needs no call to the node that made it. A holder
may hand on a slip of their own, signed by them, that names the slip it narrows (``parent``, its
digest): never wider. Each link is held to its parent: its actions some of the parent's, the same
resource, an end no later, and a use count no larger. A chain is valid when every link verifies and narrows, and none has ended.

A slip carries:

``grantor``   who signs it (the person approving, or the holder handing on)
``grantee``   who may act on it
``on``        the artifact or collection it covers
``actions``   what the grantee may do there (`prism.trust.ledger.ACTIONS`)
``until``     when it ends (ISO 8601, UTC)
``uses``      how many times it may be used, or None for no count
``parent``    the digest of the slip it narrows, None for the person's own
``does``      the one request it permits, when it names one: ``{"op", "args"}``, the operation and
              the SHA-256 of its arguments (`does`), so a slip for one commit's deploy permits that
              commit's and no other
``from``      when it starts (ISO 8601, UTC): not before
``revokes``   the digest of the slip it ends, on a revoke
``assurance`` how the person confirmed it: ``{"act", "session_age"}``, the act `tap`, `passkey` or
              `biometric` (`ACTS`) and the age in seconds of the session they acted in
``sig``       the grantor's signature over everything above

``does``, ``from``, ``revokes`` and ``assurance`` are signed when set and absent otherwise, so a slip that names
none of them signs exactly the fields above them. A slip carrying any other field is refused: a
condition the checker cannot read is a condition it cannot hold.

Approve, decline and revoke are all slips. A decline permits nothing (``actions`` empty) and names
the request it answers (``does``, `decline`). A revoke permits nothing and names the slip it ends
(``revokes``, `revoke`): a checker that holds a revoke signed by the ended slip's own grantor
refuses that slip, and every slip handed on from it (`verify`'s ``revokes``).

A person approves with one gesture, by default a tap: Approve or Decline pressed in a session they
are signed in to. The issuer they signed in with signs that slip (`issue`): ``sig`` is ``{"issuer":
{"kid", "signature"}}``, RS256 or Ed25519 over the body by the issuer's published key, and the
slip's ``assurance`` is ``tap`` with the session's age. A request that needs more names it
(``needs``, `verify`), and the person confirms with a passkey instead.

With a passkey, a person signs on their own device: ``sig`` is a WebAuthn assertion (``{"webauthn":
{"credential_id", "authenticator_data", "client_data_json", "signature"}}``, each base64url)
whose challenge is the slip's body digest (`challenge`), made by one of the person's passkeys,
named by its credential id. The person's passkey public keys are the ones their Origin publishes
(``GET /auth/passkey/keys/{person_id}``, read by `published_keys`), enrolled only by the person's
own passkey ceremony there. No server holds that key, so neither a seat acting for the person nor a node can sign as them.
The verifier checks the assertion offline: its type is ``webauthn.get``, its challenge is this
slip's, the authenticator data names the relying party (``rp_id``) and says the person was present,
and the signature over the authenticator data and the client data's hash verifies
by the credential's key (P-256 or Ed25519). A slip a seat hands on is signed by the seat's own
Ed25519 key (``sig`` hex): a seat has no passkey, and a handed-on slip only narrows a person's.
The first link of a chain, the person's own approval, is an issuer's tap or a passkey's assertion.

What the signature shows is the assurance the slip was given: an issuer's signature is a tap, an
assertion is a passkey, and one whose authenticator says the person was verified (biometric or PIN)
is biometric. A slip whose ``assurance`` claims more than its signature shows is refused. A request
names what it needs as ``{"act", "session_age"}``: the slip's act ranks at least that (`ACTS`, least
first), and a tap's session was no older than that many seconds.

A use count is a bound the checker keeps: a signature cannot count, so whoever acts on a slip
records each use against its digest and refuses one past ``uses``.
"""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from prism.trust.ledger import ACTIONS

#: A slip stored as an artifact has this content type.
SLIP_CONTENT_TYPE = "application/vnd.agience.permission-slip+json"
#: What a slip's signature always covers.
FIELDS = ("grantor", "grantee", "on", "actions", "until", "uses", "parent")
#: What it covers when set: the request it names, when it starts, and the slip it ends.
CONDITIONS = ("does", "from", "revokes", "assurance")
#: How a person confirms a slip, least first.
ACTS = ("tap", "passkey", "biometric")
#: Every field a checker reads; a slip with any other is refused.
KNOWN = frozenset(FIELDS + CONDITIONS + ("sig",))


class SlipRefused(ValueError):
    """A slip, or a chain of them, that grants nothing: unsigned, tampered, wider than its parent,
    or ended."""


def _canonical(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode()


def _when(value: str) -> datetime:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as e:
        raise SlipRefused(f"until {value!r} is not an ISO 8601 time") from e
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _body(slip: Dict) -> Dict:
    body = {k: slip.get(k) for k in FIELDS}
    body.update({k: slip[k] for k in CONDITIONS if slip.get(k) is not None})
    return body


def _readable(slip: Dict) -> None:
    unknown = sorted(set(slip) - KNOWN)
    if unknown:
        raise SlipRefused(f"a slip carries a condition this checker cannot read: {', '.join(unknown)}")


def does(op: str, args) -> Dict:
    """The request a slip names: the operation ``op`` and the SHA-256 of its arguments ``args``
    (any JSON value, read as compact JSON with sorted keys)."""
    if not op:
        raise SlipRefused("a request names its operation")
    return {"op": str(op), "args": hashlib.sha256(_canonical(args)).hexdigest()}


def make(grantor: str, grantee: str, on: str, actions: Iterable[str], until: str,
         uses: Optional[int] = None, parent: Optional[str] = None, *, does: Optional[Dict] = None,
         from_: Optional[str] = None, revokes: Optional[str] = None) -> Dict:
    """An unsigned slip, its fields checked. One that permits no action names what it answers:
    the request it declines (``does``) or the slip it ends (``revokes``)."""
    acts = sorted(set(actions))
    unknown = [a for a in acts if a not in ACTIONS]
    if unknown or not (acts or does or revokes):
        raise SlipRefused(f"actions must be some of {', '.join(ACTIONS)} (got {acts})")
    if not (grantor and grantee and on):
        raise SlipRefused("a slip names its grantor, grantee and what it is on")
    if uses is not None and (not isinstance(uses, int) or uses < 1):
        raise SlipRefused("uses is a positive count, or None")
    if does is not None and not (isinstance(does, dict) and set(does) == {"op", "args"}):
        raise SlipRefused("does names a request as {op, args}")
    if from_ is not None and _when(from_) >= _when(until):
        raise SlipRefused("a slip starts before it ends")
    _when(until)
    slip = {"grantor": grantor, "grantee": grantee, "on": on, "actions": acts, "until": until,
            "uses": uses, "parent": parent}
    slip.update({k: v for k, v in (("does", does), ("from", from_), ("revokes", revokes)) if v is not None})
    return slip


def decline(grantor: str, grantee: str, on: str, request: Dict, until: str) -> Dict:
    """An unsigned decline: ``grantor`` answers ``grantee``'s request (`does`) on ``on`` with no."""
    return make(grantor, grantee, on, (), until, does=request)


def declining(asked: Dict) -> Dict:
    """The unsigned decline of slip ``asked``, for its grantor to sign: it names the request
    ``asked`` names, else ``asked`` itself (the request to sign its body, `does`)."""
    return decline(asked["grantor"], asked["grantee"], asked["on"],
                   asked.get("does") or does("sign", _body(asked)), asked["until"])


def revoke(ended: Dict) -> Dict:
    """An unsigned revoke of slip ``ended``, for its grantor to sign: it ends ``ended`` and every
    slip handed on from it."""
    return make(ended["grantor"], ended["grantee"], ended["on"], (), ended["until"],
                revokes=digest(ended))


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def challenge(slip: Dict) -> str:
    """The WebAuthn challenge a person's passkey signs for ``slip``: its body's SHA-256, base64url."""
    return _b64url(hashlib.sha256(_canonical(_body(slip))).digest())


def attach(slip: Dict, credential_id: str, authenticator_data: str, client_data_json: str,
           signature: str) -> Dict:
    """``slip`` signed by the person's passkey ``credential_id``: the assertion the browser
    returned for `challenge`."""
    return {**_body(slip), "sig": {"webauthn": {"credential_id": credential_id,
                                                "authenticator_data": authenticator_data,
                                                "client_data_json": client_data_json,
                                                "signature": signature}}}


def _verify_webauthn(slip: Dict, key, rp_id: str) -> str:
    a = (slip.get("sig") or {}).get("webauthn") or {}
    try:
        auth = _unb64url(a["authenticator_data"])
        client = _unb64url(a["client_data_json"])
        sig = _unb64url(a["signature"])
        data = json.loads(client.decode("utf-8"))
    except (KeyError, ValueError, TypeError) as e:
        raise SlipRefused("a slip's assertion does not read") from e
    if data.get("type") != "webauthn.get" or data.get("challenge") != challenge(slip):
        raise SlipRefused("a slip's assertion is not for this slip")
    if len(auth) < 37 or auth[:32] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise SlipRefused(f"a slip's assertion is not for {rp_id}")
    if not auth[32] & 0x01:
        raise SlipRefused("a slip's assertion does not say the person was present")
    signed = auth + hashlib.sha256(client).digest()
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, signed, ec.ECDSA(hashes.SHA256()))
        else:
            key.verify(sig, signed)
    except (InvalidSignature, ValueError, TypeError) as e:
        raise SlipRefused(f"a slip does not verify as {slip.get('grantor')!r}'s passkey") from e
    return "biometric" if auth[32] & 0x04 else "passkey"


def _verify_by(key, signature: bytes, data: bytes) -> None:
    if isinstance(key, rsa.RSAPublicKey):
        key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
    else:
        key.verify(signature, data)


def issue(slip: Dict, key, kid: str, session_age: int) -> Dict:
    """``slip`` as the issuer a person signed in with signs it for their tap in a session
    ``session_age`` seconds old: ``key`` is the issuer's RSA or Ed25519 private key, published
    under ``kid``."""
    if not isinstance(session_age, int) or session_age < 0:
        raise SlipRefused("a tap names its session's age in seconds")
    body = _body({**slip, "assurance": {"act": "tap", "session_age": session_age}})
    data = _canonical(body)
    raw = (key.sign(data, padding.PKCS1v15(), hashes.SHA256())
           if isinstance(key, rsa.RSAPrivateKey) else key.sign(data))
    return {**body, "sig": {"issuer": {"kid": kid, "signature": _b64url(raw)}}}


def issuer_keys(jwks: Dict) -> Dict[str, object]:
    """The public keys in an issuer's published JWKS (``{"keys": [...]}``), by kid: RSA and Ed25519."""
    out: Dict[str, object] = {}
    for k in jwks.get("keys") or ():
        try:
            if k.get("kty") == "RSA":
                out[k["kid"]] = rsa.RSAPublicNumbers(
                    int.from_bytes(_unb64url(k["e"]), "big"),
                    int.from_bytes(_unb64url(k["n"]), "big")).public_key()
            elif k.get("kty") == "OKP" and k.get("crv") == "Ed25519":
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                out[k["kid"]] = Ed25519PublicKey.from_public_bytes(_unb64url(k["x"]))
        except (KeyError, ValueError, TypeError):
            continue
    return out


def sign(slip: Dict, key: Ed25519PrivateKey) -> Dict:
    """``slip`` signed by its grantor's ``key``."""
    body = _body(slip)
    return {**body, "sig": key.sign(_canonical(body)).hex()}


def digest(slip: Dict) -> str:
    """The slip's digest, its signature included: what a slip handed on from it names."""
    return hashlib.sha256(_canonical({**_body(slip), "sig": slip.get("sig")})).hexdigest()


def hand_on(parent: Dict, key: Ed25519PrivateKey, grantee: str, *,
            actions: Optional[Iterable[str]] = None, until: Optional[str] = None,
            uses: Optional[int] = None) -> Dict:
    """A slip the parent's grantee signs with ``key`` for ``grantee``: the parent's own bounds unless
    narrowed. One wider than its parent is refused here, as every checker refuses it."""
    child = sign(make(parent["grantee"], grantee, parent["on"],
                      parent["actions"] if actions is None else actions,
                      parent["until"] if until is None else until,
                      parent.get("uses") if uses is None else uses, digest(parent),
                      does=parent.get("does"), from_=parent.get("from")), key)
    _narrows(parent, child)
    return child


def _narrows(parent: Dict, child: Dict) -> None:
    if child.get("parent") != digest(parent):
        raise SlipRefused("a slip handed on names the digest of the slip it narrows")
    if child.get("grantor") != parent.get("grantee"):
        raise SlipRefused("only a slip's grantee hands it on")
    if child.get("on") != parent.get("on"):
        raise SlipRefused("a slip handed on covers what its parent covers")
    if not set(child.get("actions") or ()) <= set(parent.get("actions") or ()):
        raise SlipRefused("a slip handed on grants no action its parent does not")
    if _when(child["until"]) > _when(parent["until"]):
        raise SlipRefused("a slip handed on ends no later than its parent")
    if parent.get("uses") is not None and (child.get("uses") is None
                                           or child["uses"] > parent["uses"]):
        raise SlipRefused("a slip handed on allows no more uses than its parent")
    if parent.get("does") is not None and child.get("does") != parent["does"]:
        raise SlipRefused("a slip handed on names the request its parent names")
    if parent.get("from") is not None and (child.get("from") is None
                                           or _when(child["from"]) < _when(parent["from"])):
        raise SlipRefused("a slip handed on starts no earlier than its parent")


def published_keys(document: Dict) -> Dict[str, object]:
    """The passkey public keys in a person's published document (Origin's ``{"rp_id", "keys":
    [{"credential_id", "public_key_pem"}]}``), by credential id."""
    return {k["credential_id"]: serialization.load_pem_public_key(k["public_key_pem"].encode("ascii"))
            for k in document.get("keys") or ()}


def _signed(slip: Dict, public_key_of: Callable[[str, Optional[str]], object], rp_id: str,
            issuer_key_of: Optional[Callable[[str], object]] = None) -> Optional[str]:
    """``slip``'s signature verifies: an issuer's for a tap (``issuer_key_of(kid)``), a passkey's
    WebAuthn assertion for ``rp_id``, or a seat's Ed25519 signature by its grantor's key. Answers
    the act it shows (`ACTS`), None for a seat's. A stated ``assurance`` above it is refused."""
    sig = slip.get("sig")
    act = _act(slip, public_key_of, rp_id, issuer_key_of, sig)
    stated = slip.get("assurance")
    if stated is not None:
        if not (isinstance(stated, dict) and set(stated) == {"act", "session_age"}
                and stated["act"] in ACTS and isinstance(stated["session_age"], int)
                and stated["session_age"] >= 0):
            raise SlipRefused("assurance names its act and its session's age in seconds")
        if act is None or ACTS.index(stated["act"]) > ACTS.index(act):
            raise SlipRefused(f"a slip claims {stated['act']} but its signature shows {act}")
    elif act == "tap":
        raise SlipRefused("an issuer's slip names the session it was tapped in")
    return act


def _act(slip: Dict, public_key_of, rp_id: str, issuer_key_of, sig) -> Optional[str]:
    if isinstance(sig, dict) and "issuer" in sig:
        i = sig.get("issuer") or {}
        try:
            get = issuer_key_of.__getitem__ if isinstance(issuer_key_of, dict) else issuer_key_of
            key = (get or {}.__getitem__)(str(i.get("kid")))
        except KeyError as e:
            raise SlipRefused(f"no published issuer key {i.get('kid')!r}") from e
        try:
            _verify_by(key, _unb64url(str(i.get("signature") or "")), _canonical(_body(slip)))
        except (InvalidSignature, ValueError, TypeError) as e:
            raise SlipRefused("a slip does not verify as its issuer's") from e
        return "tap"
    try:
        credential = (sig.get("webauthn") or {}).get("credential_id") if isinstance(sig, dict) else None
        key = public_key_of(slip["grantor"], credential)
    except KeyError as e:
        raise SlipRefused(f"no public key for {slip.get('grantor')!r}") from e
    if isinstance(sig, dict):
        return _verify_webauthn(slip, key, rp_id)
    if isinstance(sig, str):
        try:
            key.verify(bytes.fromhex(sig), _canonical(_body(slip)))
        except (InvalidSignature, ValueError, TypeError) as e:
            raise SlipRefused(f"a slip does not verify as {slip.get('grantor')!r}'s") from e
        return None
    raise SlipRefused("a slip is not signed")


def _meets(act: Optional[str], stated: Optional[Dict], needs: Optional[Dict]) -> None:
    if not needs:
        return
    want = needs.get("act") or ACTS[0]
    if want not in ACTS:
        raise SlipRefused(f"a request needs {want!r}, which no slip can give")
    if act is None or ACTS.index(act) < ACTS.index(want):
        raise SlipRefused(f"the request needs {want}; the slip was given {act}")
    limit = needs.get("session_age")
    if act == "tap" and limit is not None and (stated or {}).get("session_age", limit + 1) > limit:
        raise SlipRefused(f"the request needs a session at most {limit} s old")


def verify(chain: Sequence[Dict], public_key_of: Callable[[str, Optional[str]], object], rp_id: str,
           now: Optional[datetime] = None, revokes: Iterable[Dict] = (), *,
           issuer_key_of: Optional[Callable[[str], object]] = None,
           needs: Optional[Dict] = None) -> Dict:
    """The last slip of ``chain`` when the chain grants: the first is the approving person's own
    (no parent), each later one is handed on from the one before and narrows it, every signature
    verifies by its grantor's public key (``public_key_of(grantor, credential_id)``: the named
    passkey's P-256 or Ed25519 key for a person, or with credential_id None a seat's Ed25519 key),
    the first as an issuer's tap (``issuer_key_of(kid)``) or a WebAuthn assertion for ``rp_id``,
    given at least the assurance ``needs`` names (`_meets`), each carries only fields a checker reads, each
    has started and none has ended, and none is ended by a revoke in ``revokes`` signed by its own
    grantor. Else `SlipRefused`. Nothing here reads a store or a network: the keys are the whole
    check."""
    if not chain:
        raise SlipRefused("no slip")
    now = now or datetime.now(timezone.utc)
    links: List[Dict] = list(chain)
    if links[0].get("parent") is not None:
        raise SlipRefused("a chain starts at the approving person's own slip")
    for i, slip in enumerate(links):
        _readable(slip)
        if i == 0 and not isinstance(slip.get("sig"), dict):
            raise SlipRefused("the person's own slip is a tap or their passkey's")
        act = _signed(slip, public_key_of, rp_id, issuer_key_of)
        if i == 0:
            _meets(act, slip.get("assurance"), needs)
        if i:
            _narrows(links[i - 1], slip)
        if slip.get("from") is not None and _when(slip["from"]) > now:
            raise SlipRefused(f"a slip starts at {slip['from']}")
        if _when(slip["until"]) <= now:
            raise SlipRefused(f"a slip ended at {slip['until']}")
    by_digest = {digest(slip): slip for slip in links}
    for r in revokes:
        ended = by_digest.get(r.get("revokes"))
        if ended is None or r.get("grantor") != ended.get("grantor"):
            continue
        try:
            _readable(r)
            _signed(r, public_key_of, rp_id, issuer_key_of)
        except SlipRefused:
            continue
        raise SlipRefused(f"a slip was revoked by {r['grantor']!r}")
    return links[-1]


def allows(chain: Sequence[Dict], public_key_of: Callable[[str, Optional[str]], object], rp_id: str, who: str,
           action: str, on: str, now: Optional[datetime] = None, *, request: Optional[Dict] = None,
           revokes: Iterable[Dict] = (), issuer_key_of: Optional[Callable[[str], object]] = None,
           needs: Optional[Dict] = None) -> bool:
    """Whether ``chain`` lets ``who`` do ``action`` on ``on`` now, for ``request`` (`does`) when the
    slip names one, given at least the assurance ``needs`` names, with none of it ended by a revoke
    in ``revokes``."""
    try:
        last = verify(chain, public_key_of, rp_id, now, revokes, issuer_key_of=issuer_key_of, needs=needs)
    except SlipRefused:
        return False
    if last.get("does") is not None and last["does"] != request:
        return False
    return last["grantee"] == who and last["on"] == on and action in last["actions"]
