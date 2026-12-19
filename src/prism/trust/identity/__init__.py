"""prism.trust.identity — one identity-provider contract for every service.

Verification side of the line (see `prism.trust`): a service checks a token and maps its principal
through this contract, never through a provider's own library. A provider is one config block:

    {"provider": "origin" | "oidc" | <adapter>, "issuer": "<iss>", "audience": "<client id>",
     "jwks_uri": "<url>" | "jwks": {"keys": [...]}, "namespace": "<tenant key>",
     "groups_claim": "groups", "capabilities": ["scim", ...]}

`provider_for(cfg)` builds it. Each provider answers four things:

- where its keys are: `jwks_uri` given, an inline `jwks`, or `discovery_url()` to find them;
- whether a token is its own and valid: `decode(token, key, audience=...)`, signature, issuer,
  audience and expiry, by the key the caller resolved (fetching, caching and the fetch allowlist
  are the service's, since they are policy);
- who the token names: `principal(claims)`, a person or an agent, keyed by (tenant, subject), with
  the groups its groups claim lists;
- what else it offers: `capabilities`, flags named after the open standard each stands for, so any
  provider that speaks the standard is used the same way.

A provider that offers `CIBA` takes step-up approvals: `backchannel(http, client_auth)` returns a
`ciba.Backchannel` at its two endpoints (`backchannel_endpoints`: a block's
`backchannel_authentication_endpoint` and `token_endpoint`, or the adapter's own), which asks a
person to approve one action on their device and polls for the answer (approved, denied, timed out).
`MemoryCibaIssuer` (in `.ciba_memory`) is a fake issuer that answers the same way.

A provider that offers `SHARED_SIGNALS` sends Security Event Tokens (RFC 8417) to a receiver.
`session_revoked(token, key)` reads one: when it carries the CAEP session-revoked event, it returns
the subject whose session ended and when, so the receiver ends that person's sign-ins.
`credential_changed(token, key)` reads the CAEP credential-change event the same way: the subject,
when, and which credential changed how, so the receiver can end the sign-ins that credential made.

A provider that offers `AGENT_DIRECTORY` keeps a directory of agents beside its people.
`directory(http, token=...)` returns its `AgentDirectory`: each Agience agent is one `AgentRecord`
there, keyed by its artifact id and owned by its person, put, removed and given keys along with
the agent. The directory reaches the provider through a `Transport` the caller passes in, so this
package imports no HTTP client. `MemoryDirectory` (in `.memory`) keeps the same directory in a dict.

The user id a principal carries is a uuid5 of (tenant, subject) in a fixed namespace: the same id
on every service and every login, and two issuers that mint the same `sub` never meet. Changing the
namespace would re-key every outside user.
"""
from __future__ import annotations

import collections
import enum
import json
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Protocol, Tuple, runtime_checkable

#: Signature algorithms a provider's tokens may use.
ALGORITHMS = ("RS256", "RS384", "RS512", "ES256")
#: How many built keys `decode` keeps (oldest out): one per key and algorithm an issuer signs with.
KEYS_KEPT = 64
_BUILT: "collections.OrderedDict[Tuple[str, str], Any]" = collections.OrderedDict()
_BUILT_LOCK = threading.Lock()


def _built_key(key: Mapping[str, Any], token: str) -> Any:
    """`key` built for the algorithm the token's header names, once per key and algorithm: building an RSA
    key from its JWK costs more than checking the signature, so a key is built once and reused for every
    token it checks, and a rotated key is a new entry. A header that cannot be read, an algorithm outside
    ALGORITHMS or a key that will not build is answered with the key as given, so jose refuses it as before."""
    from jose import jwk, jwt

    try:
        alg = jwt.get_unverified_header(token).get("alg")
    except Exception:
        return dict(key)
    if alg not in ALGORITHMS:
        return dict(key)
    k = (json.dumps(dict(key), sort_keys=True, default=str), alg)
    with _BUILT_LOCK:
        hit = _BUILT.get(k)
        if hit is not None:
            _BUILT.move_to_end(k)
            return hit
    try:
        built = jwk.construct(dict(key), alg)
    except Exception:
        return dict(key)
    with _BUILT_LOCK:
        _BUILT[k] = built
        while len(_BUILT) > KEYS_KEPT:
            _BUILT.popitem(last=False)
    return built


#: The namespace of every outside user's id. Never change it: it would re-key every outside user.
USER_NAMESPACE = uuid.UUID("a9c1e0de-1d9f-4e7a-8b2c-9f0e1d2c3b4a")


class Capability(enum.Flag):
    """What a provider offers beyond token checks, each by its open standard."""
    NONE = 0
    DISCOVERY = enum.auto()            # OIDC discovery and JWKS
    GROUPS = enum.auto()               # a groups claim
    SCIM = enum.auto()                 # SCIM 2.0 provisioning, Agience as the server
    TOKEN_EXCHANGE = enum.auto()       # RFC 8693
    ID_JAG = enum.auto()               # identity assertion authorization grant (IETF draft)
    PRIVATE_KEY_JWT = enum.auto()      # RFC 7523 client authentication
    DPOP = enum.auto()                 # RFC 9449
    CIBA = enum.auto()                 # OpenID client-initiated backchannel authentication
    ACR_STEP_UP = enum.auto()          # acr_values and max_age
    BACKCHANNEL_LOGOUT = enum.auto()   # OIDC back-channel logout
    SHARED_SIGNALS = enum.auto()       # OpenID Shared Signals (SSF, CAEP)
    AGENT_DIRECTORY = enum.auto()      # a directory of agents, each owned by a person

    @classmethod
    def parse(cls, names: Iterable[str]) -> "Capability":
        """Flags from their names (`"token_exchange"`, `"DPOP"`); an unknown name is refused."""
        out = cls.NONE
        for n in names or ():
            try:
                out |= cls[str(n).strip().upper()]
            except KeyError:
                raise ValueError(f"unknown identity capability: {n!r}") from None
        return out


class ProviderError(ValueError):
    """A provider block that cannot be used."""


@dataclass(frozen=True)
class Principal:
    """Who a token names: `kind` is "person" or "agent"; `user_id` is stable per (tenant, subject)."""
    issuer: str
    subject: str
    tenant: str
    user_id: str
    kind: str = "person"
    groups: Tuple[str, ...] = ()


#: The CAEP event a provider's Shared Signals transmitter sends when a person's session ends.
SESSION_REVOKED = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"


@dataclass(frozen=True)
class SessionRevoked:
    """A provider ended `subject`'s session at `at` (epoch seconds)."""
    subject: str
    at: float


#: The CAEP event a provider's Shared Signals transmitter sends when a person's credential changes.
CREDENTIAL_CHANGE = "https://schemas.openid.net/secevent/caep/event-type/credential-change"


@dataclass(frozen=True)
class CredentialChanged:
    """A provider changed `subject`'s credential at `at` (epoch seconds): `credential_type` (for
    example "password" or "fido2-roaming") and `change_type` ("create", "revoke", "update" or
    "delete"), each "" when the event names none."""
    subject: str
    at: float
    credential_type: str = ""
    change_type: str = ""


def user_id_for(tenant: str, subject: str) -> str:
    return str(uuid.uuid5(USER_NAMESPACE, f"{tenant}\n{subject}"))


# ── the agent directory ──────────────────────────────────────────────────────────────────────────

class DirectoryError(RuntimeError):
    """A directory call the provider refused or failed: `status` is its HTTP status (0 when none)."""

    def __init__(self, message: str, status: int = 0, body: Any = None):
        super().__init__(message)
        self.status = status
        self.body = body


class Transport(Protocol):
    """How a directory reaches its provider: one HTTP request, `json` sent as the body when given.
    Returns (status, body), the body parsed from JSON (a dict, a list, or None when empty). It
    raises only when no response came back; a refusal is a status, not an exception."""

    def __call__(self, method: str, url: str, *, headers: Optional[Mapping[str, str]] = None,
                 json: Any = None) -> Tuple[int, Any]: ...


#: A bearer token for the directory's API, asked for on each call (the caller caches and renews it).
TokenSource = Callable[[], str]


@dataclass(frozen=True)
class AgentRecord:
    """One Agience agent as a directory keeps it. `ref` is its artifact id, the stable key;
    `owner_subject` is its person's subject at the provider."""
    ref: str
    name: str
    owner_subject: str
    kind: str = "agent"
    description: str = ""


@runtime_checkable
class AgentDirectory(Protocol):
    """A provider's directory of agents, kept in step with Agience's."""

    def put_agent(self, rec: AgentRecord) -> str:
        """Create the agent, or update the one already kept for `rec.ref`; returns the provider's
        id for it, the same id for the same ref."""
        ...

    def find(self, ref: str) -> Optional[str]:
        """The provider's id for the agent kept for `ref`, or None: how a removed artifact's agent
        is found, since the artifact is gone."""
        ...

    def remove_agent(self, provider_agent_id: str) -> None:
        """Remove the agent; one already gone is not an error."""
        ...

    def set_credential(self, provider_agent_id: str, jwk: Mapping[str, Any]) -> None:
        """Add a public key (a JWK with a `kid`) the agent signs with, replacing one of that kid."""
        ...

    def remove_credential(self, provider_agent_id: str, kid: str) -> None:
        """Remove the agent's key `kid`; one already gone is not an error."""
        ...


@dataclass(frozen=True)
class IdentityProvider:
    """The contract. Subclasses set their kind, default capabilities and claim reading."""
    issuer: str
    audience: Optional[str] = None
    jwks_uri: Optional[str] = None
    jwks: Optional[Dict[str, Any]] = None
    namespace: Optional[str] = None
    groups_claim: Optional[str] = None
    capabilities: Capability = Capability.DISCOVERY
    config: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    kind = "oidc"

    @property
    def tenant(self) -> str:
        """The tenant key: the pinned namespace (it survives an issuer move), else the issuer."""
        return self.namespace or self.issuer

    def discovery_url(self) -> str:
        return self.issuer.rstrip("/") + "/.well-known/openid-configuration"

    def offers(self, cap: Capability) -> bool:
        return bool(self.capabilities & cap) and cap is not Capability.NONE

    def directory(self, http: Optional[Transport] = None, *,
                  token: Optional[TokenSource] = None) -> Optional[AgentDirectory]:
        """The provider's agent directory over `http`, authenticated by `token`, or None when it
        does not offer `AGENT_DIRECTORY`."""
        return None

    def directory_grant(self) -> Optional[Tuple[str, str]]:
        """The token endpoint and scope a service's client-credentials grant uses to reach the
        agent directory, or None when the provider has no directory."""
        return None

    def backchannel_endpoints(self) -> Tuple[str, str]:
        """The CIBA backchannel authentication endpoint and token endpoint: the block's
        `backchannel_authentication_endpoint` and `token_endpoint`. Raises when the block names none."""
        auth = str(self.config.get("backchannel_authentication_endpoint") or "")
        token = str(self.config.get("token_endpoint") or "")
        if not (auth and token):
            raise ProviderError("CIBA needs the block's backchannel_authentication_endpoint and token_endpoint")
        return auth, token

    def backchannel(self, http: Any, client_auth: Callable[[str], Mapping[str, str]], *,
                    clock: Optional[Callable[[], float]] = None) -> Optional[Any]:
        """A `ciba.Backchannel` at this provider over `http` (a `ciba.FormTransport`), the client
        authenticated by `client_auth`, or None when the provider does not offer `CIBA`."""
        if not self.offers(Capability.CIBA):
            return None
        from .ciba import Backchannel

        auth, token = self.backchannel_endpoints()
        return Backchannel(auth, token, http, client_auth, **({"clock": clock} if clock else {}))

    def decode(self, token: str, key: Mapping[str, Any], *, audience: Optional[str] = None,
               verify_aud: Optional[bool] = None) -> Dict[str, Any]:
        """The token's claims, checked against `key`: signature, issuer, expiry, and the audience
        (`audience`, else the provider's; `verify_aud` False skips it, for a caller that checks the
        audience itself). Raises on anything invalid. The key is built once and reused (_built_key)."""
        from jose import jwt

        aud = audience or self.audience
        check_aud = bool(aud) if verify_aud is None else verify_aud
        return jwt.decode(token, _built_key(key, token), algorithms=list(ALGORITHMS), issuer=self.issuer,
                          audience=aud if check_aud else None, options={"verify_aud": check_aud})

    def subject_of(self, claims: Mapping[str, Any]) -> Optional[str]:
        sub = claims.get("sub")
        return str(sub) if sub else None

    def session_revoked(self, token: str, key: Mapping[str, Any], *,
                        audience: Optional[str] = None) -> Optional[SessionRevoked]:
        """The session a Security Event Token from this provider says ended, or None when the
        provider offers no `SHARED_SIGNALS` or the token carries no session-revoked event for a
        subject of this issuer. The token is checked as `decode` checks any (signature, issuer,
        audience); one that fails raises."""
        read = self._signal(token, key, SESSION_REVOKED, audience)
        return SessionRevoked(subject=read[0], at=read[1]) if read else None

    def credential_changed(self, token: str, key: Mapping[str, Any], *,
                           audience: Optional[str] = None) -> Optional[CredentialChanged]:
        """The credential change a Security Event Token from this provider reports, or None when
        the provider offers no `SHARED_SIGNALS` or the token carries no credential-change event for
        a subject of this issuer. The token is checked as `session_revoked` checks it."""
        read = self._signal(token, key, CREDENTIAL_CHANGE, audience)
        if not read:
            return None
        sub, at, event = read
        return CredentialChanged(subject=sub, at=at,
                                 credential_type=str(event.get("credential_type") or ""),
                                 change_type=str(event.get("change_type") or ""))

    def _signal(self, token: str, key: Mapping[str, Any], event_type: str,
                audience: Optional[str]) -> Optional[Tuple[str, float, Mapping[str, Any]]]:
        """The subject, time and body of the `event_type` event in a Security Event Token, or
        None when the provider offers no `SHARED_SIGNALS`, the token carries no such event, or
        its subject is not of this issuer. A token `decode` refuses raises."""
        if not self.offers(Capability.SHARED_SIGNALS):
            return None
        claims = self.decode(token, key, audience=audience)
        events = claims.get("events")
        event = events.get(event_type) if isinstance(events, dict) else None
        if not isinstance(event, dict):
            return None
        sub = self._signal_subject(event.get("subject") or claims.get("sub_id"))             or self.subject_of(claims)
        at = event.get("event_timestamp", claims.get("iat"))
        if not sub or isinstance(at, bool) or not isinstance(at, (int, float)):
            return None
        return sub, float(at), event

    def _signal_subject(self, ident: Any) -> Optional[str]:
        """The subject a Shared Signals subject identifier (RFC 9493) names at this issuer: an
        `iss_sub` of this issuer, an `opaque` id, or the `user` of a complex subject."""
        if not isinstance(ident, dict):
            return None
        if isinstance(ident.get("user"), dict):
            return self._signal_subject(ident["user"])
        fmt = ident.get("format")
        if fmt == "iss_sub" and ident.get("iss") == self.issuer and ident.get("sub"):
            return str(ident["sub"])
        if fmt == "opaque" and ident.get("id"):
            return str(ident["id"])
        return None

    def kind_of(self, claims: Mapping[str, Any]) -> str:
        """"person" unless the provider's claims say the subject is an agent."""
        return "person"

    def groups_of(self, claims: Mapping[str, Any]) -> Tuple[str, ...]:
        if not self.groups_claim:
            return ()
        raw = claims.get(self.groups_claim)
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, (list, tuple)):
            return ()
        return tuple(sorted({str(g) for g in raw if isinstance(g, (str, int)) and str(g)}))

    def principal(self, claims: Mapping[str, Any]) -> Optional[Principal]:
        """Who verified `claims` name, or None for claims of another issuer or with no subject."""
        if claims.get("iss") != self.issuer:
            return None
        sub = self.subject_of(claims)
        if not sub:
            return None
        return Principal(issuer=self.issuer, subject=sub, tenant=self.tenant,
                         user_id=user_id_for(self.tenant, sub), kind=self.kind_of(claims),
                         groups=self.groups_of(claims))


_KINDS: Dict[str, type] = {}


def register(kind: str):
    """Class decorator: `provider_for` builds `kind` blocks with this class."""
    def deco(cls):
        cls.kind = kind
        _KINDS[kind] = cls
        return cls
    return deco


def _load_kinds() -> None:
    """Import every module of this package: each registers its kind. Found, not listed, so this
    module names no provider."""
    import importlib
    import pkgutil

    for m in pkgutil.iter_modules(__path__):
        importlib.import_module(f"{__name__}.{m.name}")


def provider_for(cfg: Mapping[str, Any]) -> IdentityProvider:
    """A provider from its config block. `provider` names the kind ("oidc" when absent)."""
    _load_kinds()
    if not isinstance(cfg, Mapping):
        raise ProviderError("an identity provider block is a mapping")
    kind = str(cfg.get("provider") or "oidc").lower()
    cls = _KINDS.get(kind)
    if cls is None:
        raise ProviderError(f"unknown identity provider {kind!r}; known: {', '.join(sorted(_KINDS))}")
    return cls.from_config(cfg)


def known_kinds() -> Tuple[str, ...]:
    _load_kinds()
    return tuple(sorted(_KINDS))


__all__ = ["ALGORITHMS", "USER_NAMESPACE", "AgentDirectory", "AgentRecord", "CREDENTIAL_CHANGE", "Capability",
           "CredentialChanged", "DirectoryError",
           "IdentityProvider", "Principal", "ProviderError", "TokenSource", "Transport", "known_kinds",
           "SESSION_REVOKED", "SessionRevoked", "provider_for", "register", "user_id_for"]
