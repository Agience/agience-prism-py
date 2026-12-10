"""How an agent or a service proves itself to an identity provider, and how a service checks a token
held by its key.

Client side:

- `client_assertion(...)`: private_key_jwt client authentication (RFC 7523). The client signs a
  short JWT with its own key, so no shared secret is sent to the token endpoint.
- `dpop_proof(...)`: a DPoP proof (RFC 9449), signed with the client's key for one request. A token
  the provider issues against it carries `cnf.jkt`, the key's thumbprint, and is of no use without
  a fresh proof from the same key.

Service side:

- `verify_dpop_proof(...)`: checks one proof against the request it came with (method, URL, time,
  one use of its `jti`, and the access token's hash) and returns its key's thumbprint.
- `require_bound(claims, ...)`: a token bound to a key (`cnf.jkt`) is taken only with a proof from
  that key; a bound token sent without one, or with another key's, is refused.

The client's key is the caller's to hold, sealed (`prism.trust.sealing`); nothing here stores it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from typing import Any, Callable, Mapping, MutableMapping, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from . import ProviderError

#: Algorithms a client key may sign an assertion or a proof with.
PROOF_ALGORITHMS = ("ES256", "RS256")
#: How long a client assertion lasts.
ASSERTION_SECONDS = 60
#: How far a proof's `iat` may be from now, either way.
PROOF_WINDOW_SECONDS = 300
DPOP_TYP = "dpop+jwt"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _int_b64(n: int) -> str:
    return _b64(n.to_bytes((n.bit_length() + 7) // 8 or 1, "big"))


def public_jwk(private_key: Any) -> dict:
    """The public half of an EC P-256 or RSA key, as a JWK."""
    pub = private_key.public_key()
    if isinstance(pub, ec.EllipticCurvePublicKey):
        if not isinstance(pub.curve, ec.SECP256R1):
            raise ProviderError("a client key on a curve other than P-256 is not taken")
        nums = pub.public_numbers()
        return {"kty": "EC", "crv": "P-256", "x": _b64(nums.x.to_bytes(32, "big")),
                "y": _b64(nums.y.to_bytes(32, "big"))}
    if isinstance(pub, rsa.RSAPublicKey):
        nums = pub.public_numbers()
        return {"kty": "RSA", "n": _int_b64(nums.n), "e": _int_b64(nums.e)}
    raise ProviderError("a client key is EC P-256 or RSA")


#: The members of each key type a thumbprint covers (RFC 7638), and only those.
_THUMB_MEMBERS = {"EC": ("crv", "kty", "x", "y"), "RSA": ("e", "kty", "n"), "OKP": ("crv", "kty", "x")}


def jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """The key's RFC 7638 SHA-256 thumbprint, base64url: what `cnf.jkt` names."""
    members = _THUMB_MEMBERS.get(str(jwk.get("kty")))
    if not members or any(m not in jwk for m in members):
        raise ProviderError("a JWK without the members of its key type has no thumbprint")
    canon = json.dumps({m: jwk[m] for m in members}, separators=(",", ":"), sort_keys=True,
                       ensure_ascii=False)
    return _b64(hashlib.sha256(canon.encode("utf-8")).digest())


def _alg_for(private_key: Any) -> str:
    return "ES256" if isinstance(private_key, ec.EllipticCurvePrivateKey) else "RS256"


def _pem(private_key: Any) -> bytes:
    return private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())


def _sign(claims: dict, private_key: Any, headers: dict) -> str:
    from jose import jwt
    return jwt.encode(claims, _pem(private_key), algorithm=_alg_for(private_key), headers=headers)


def access_token_hash(access_token: str) -> str:
    """A proof's `ath`: base64url SHA-256 of the access token it is sent with."""
    return _b64(hashlib.sha256(access_token.encode("ascii")).digest())


def client_assertion(private_key: Any, client_id: str, token_endpoint: str, *,
                     kid: Optional[str] = None, now: Optional[float] = None) -> str:
    """A private_key_jwt client assertion (RFC 7523 section 2.2): issuer and subject the client,
    audience the token endpoint, a minute long, used once."""
    t = int(time.time() if now is None else now)
    claims = {"iss": client_id, "sub": client_id, "aud": token_endpoint, "iat": t,
              "exp": t + ASSERTION_SECONDS, "jti": secrets.token_urlsafe(16)}
    return _sign(claims, private_key, {"kid": kid} if kid else {})


#: One form-encoded POST: (url, fields) -> (status, body parsed from JSON). It raises only when no
#: response came back.
FormPost = Callable[[str, Mapping[str, str]], Tuple[int, Any]]


class ClientCredentials:
    """A token source (`TokenSource`) for a service: the client-credentials grant, the client
    authenticated by a private_key_jwt assertion, the token kept until a minute before it ends."""

    RENEW_SECONDS = 60

    def __init__(self, post: FormPost, token_endpoint: str, client_id: str, private_key: Any,
                 scope: str, *, kid: Optional[str] = None, clock: Callable[[], float] = time.time):
        self.post = post
        self.token_endpoint = token_endpoint
        self.client_id = client_id
        self.private_key = private_key
        self.scope = scope
        self.kid = kid
        self.clock = clock
        self._token: Optional[str] = None
        self._until = 0.0
        self._lock = threading.Lock()

    def __call__(self) -> str:
        with self._lock:
            now = self.clock()
            if self._token is None or now >= self._until:
                self._token, self._until = self._fetch(now)
            return self._token

    def _fetch(self, now: float) -> Tuple[str, float]:
        status, body = self.post(self.token_endpoint, {
            "grant_type": "client_credentials",
            "scope": self.scope,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": client_assertion(self.private_key, self.client_id, self.token_endpoint,
                                                 kid=self.kid, now=now),
        })
        token = body.get("access_token") if isinstance(body, Mapping) else None
        if not (200 <= status < 300) or not token:
            raise ProviderError(f"the token endpoint answered {status} with no access token")
        lasts = body.get("expires_in")
        lasts = float(lasts) if isinstance(lasts, (int, float)) else 300.0
        return str(token), now + max(lasts - self.RENEW_SECONDS, 0.0)


def dpop_proof(private_key: Any, method: str, url: str, *, access_token: Optional[str] = None,
               nonce: Optional[str] = None, now: Optional[float] = None) -> str:
    """A DPoP proof (RFC 9449 section 4.2) for one request: the method and URL it is for, when, a
    one-use id, and, sent with an access token, that token's hash."""
    claims: dict = {"htm": method.upper(), "htu": _htu(url),
                    "iat": int(time.time() if now is None else now), "jti": secrets.token_urlsafe(16)}
    if access_token:
        claims["ath"] = access_token_hash(access_token)
    if nonce:
        claims["nonce"] = nonce
    return _sign(claims, private_key, {"typ": DPOP_TYP, "jwk": public_jwk(private_key)})


def _htu(url: str) -> str:
    """The URL a proof names: no query and no fragment (RFC 9449 section 4.2)."""
    return url.split("#", 1)[0].split("?", 1)[0]


class SeenProofs:
    """The `jti`s of proofs already taken, each kept for the proof window: a proof is used once.

    In memory, per process. A service with more than one process shares a store with the same two
    methods."""

    def __init__(self) -> None:
        self._seen: MutableMapping[str, float] = {}
        self._lock = threading.Lock()

    def first_use(self, jti: str, now: float) -> bool:
        with self._lock:
            for k in [k for k, until in self._seen.items() if until < now]:
                del self._seen[k]
            if jti in self._seen:
                return False
            self._seen[jti] = now + 2 * PROOF_WINDOW_SECONDS
            return True


def verify_dpop_proof(proof: str, method: str, url: str, *, seen: SeenProofs,
                      access_token: Optional[str] = None, nonce: Optional[str] = None,
                      now: Optional[float] = None) -> str:
    """Checks a DPoP proof against the request it came with; its key's thumbprint, or a
    ProviderError that says what failed."""
    from jose import jwt
    from jose.exceptions import JOSEError
    try:
        header = jwt.get_unverified_header(proof)
    except JOSEError as e:
        raise ProviderError(f"a DPoP proof that is not a JWT: {e}") from None
    if header.get("typ") != DPOP_TYP:
        raise ProviderError(f"a DPoP proof is typ {DPOP_TYP}")
    alg = header.get("alg")
    if alg not in PROOF_ALGORITHMS:
        raise ProviderError(f"a DPoP proof signed with {alg!r} is not taken")
    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or any(k in jwk for k in ("d", "p", "q", "dp", "dq", "qi")):
        raise ProviderError("a DPoP proof carries its public key, and only that")
    try:
        claims = jwt.decode(proof, jwk, algorithms=[alg], options={"verify_aud": False})
    except JOSEError as e:
        raise ProviderError(f"a DPoP proof whose signature does not check: {e}") from None
    if claims.get("htm") != method.upper() or claims.get("htu") != _htu(url):
        raise ProviderError("a DPoP proof made for another request")
    t = time.time() if now is None else now
    iat = claims.get("iat")
    if not isinstance(iat, (int, float)) or abs(t - iat) > PROOF_WINDOW_SECONDS:
        raise ProviderError("a DPoP proof outside its time window")
    if nonce is not None and claims.get("nonce") != nonce:
        raise ProviderError("a DPoP proof without the nonce the server gave")
    if access_token is not None:
        if claims.get("ath") != access_token_hash(access_token):
            raise ProviderError("a DPoP proof made for another access token")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        raise ProviderError("a DPoP proof without a jti")
    if not seen.first_use(jti, t):
        raise ProviderError("a DPoP proof used before")
    return jwk_thumbprint(jwk)


def require_bound(claims: Mapping[str, Any], proof_thumbprint: Optional[str]) -> None:
    """A token bound to a key (`cnf.jkt`) is taken only with a checked proof from that key."""
    cnf = claims.get("cnf") if isinstance(claims.get("cnf"), Mapping) else {}
    jkt = cnf.get("jkt")
    if not jkt:
        return
    if not proof_thumbprint:
        raise ProviderError("a DPoP-bound token sent without its proof")
    if not secrets.compare_digest(str(jkt), proof_thumbprint):
        raise ProviderError("a DPoP-bound token sent with another key's proof")


__all__ = ["ASSERTION_SECONDS", "DPOP_TYP", "PROOF_ALGORITHMS", "PROOF_WINDOW_SECONDS", "SeenProofs",
           "access_token_hash", "client_assertion", "dpop_proof", "jwk_thumbprint", "public_jwk",
           "require_bound", "verify_dpop_proof"]
