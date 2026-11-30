"""An agent session's sign-in to Agience (FR-032), on standards only.

The person signs in once per window: `agience-bridge login` makes the window's own ES256 key and
opens Origin's job-grant page for `agent.window.<RFC 7638 thumbprint>`, where the person approves
what sessions from this window may ask for (collections, actions, at most seven days). The page is
the only place a grant is made; the bridge never holds the person's sign-in.

Each session then makes its own key and asks: a JWT signed by the window's key, naming the agent,
its role, its home and the collections and actions it needs, bound to the session's key by
`cnf.jkt`. Origin checks the ask against the window's grant and answers with an approval token,
which carries everything about the approval. The session exchanges it (RFC 8693) with an actor
token signed by its own key (RFC 7523) for a five-minute Mantle token: `sub` the person, `act.sub`
the agent, scope `mantle:agent`. The approval is never a bearer.

Keys and tokens live in the OS key store (service `agience-bridge`), never in a file.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Protocol

ASK_TYPE = "urn:agience:params:oauth:token-type:agent-ask"
APPROVAL_TYPE = "urn:agience:params:oauth:token-type:agent-approval"
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
WINDOW_PREFIX = "agent.window."
WINDOW_MAX_DAYS = 7
#: A signed request lives this long; Origin takes at most five minutes.
SIGNED_TTL = 120
#: An access token is exchanged again this long before it ends.
REFRESH_BEFORE = 30
#: How often a session asks again while the person has not yet approved the window.
ASK_EVERY = 5.0

Post = Callable[[str, Dict[str, str]], "tuple[int, Any]"]


class SignInError(Exception):
    """A sign-in step that did not complete, in words the person can act on."""


class Store(Protocol):
    def get(self, name: str) -> Optional[str]: ...
    def set(self, name: str, value: str) -> None: ...
    def delete(self, name: str) -> None: ...


class KeyringStore:
    """The OS key store under service `agience-bridge`."""
    SERVICE = "agience-bridge"

    def __init__(self):
        try:
            import keyring
        except ImportError as exc:
            raise SignInError("the key store needs the `bridge` extra: pip install "
                              "'agience-prism[bridge]'") from exc
        self._k = keyring

    def get(self, name: str) -> Optional[str]:
        return self._k.get_password(self.SERVICE, name)

    def set(self, name: str, value: str) -> None:
        self._k.set_password(self.SERVICE, name, value)

    def delete(self, name: str) -> None:
        try:
            self._k.delete_password(self.SERVICE, name)
        except Exception:  # noqa: BLE001 - nothing stored is already deleted
            pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Key:
    """An ES256 key: makes compact JWS with its public JWK in the header."""

    def __init__(self, pem: Optional[str] = None):
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError as exc:
            raise SignInError("signing needs the `bridge` extra: pip install "
                              "'agience-prism[bridge]'") from exc
        self._ec, self._ser = ec, serialization
        self.priv = (serialization.load_pem_private_key(pem.encode("ascii"), password=None)
                     if pem else ec.generate_private_key(ec.SECP256R1()))
        nums = self.priv.public_key().public_numbers()
        self.jwk = {"kty": "EC", "crv": "P-256", "x": _b64(nums.x.to_bytes(32, "big")),
                    "y": _b64(nums.y.to_bytes(32, "big"))}

    @property
    def pem(self) -> str:
        return self.priv.private_bytes(self._ser.Encoding.PEM, self._ser.PrivateFormat.PKCS8,
                                       self._ser.NoEncryption()).decode("ascii")

    @property
    def jkt(self) -> str:
        """The RFC 7638 thumbprint."""
        canon = json.dumps({k: self.jwk[k] for k in ("crv", "kty", "x", "y")},
                           separators=(",", ":"), sort_keys=True, ensure_ascii=False)
        return _b64(hashlib.sha256(canon.encode("utf-8")).digest())

    def sign(self, claims: dict, typ: str) -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        head = _b64(json.dumps({"alg": "ES256", "typ": typ, "jwk": self.jwk},
                               separators=(",", ":")).encode())
        body = _b64(json.dumps(claims, separators=(",", ":")).encode())
        r, s = decode_dss_signature(self.priv.sign(f"{head}.{body}".encode("ascii"),
                                                   self._ec.ECDSA(hashes.SHA256())))
        return f"{head}.{body}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def claims_of(token: str) -> dict:
    """A JWT's claims, unverified: the bridge reads its own approval, Origin verifies it."""
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError) as exc:
        raise SignInError("Origin's answer is not a JWT") from exc


def urllib_post(url: str, form: Dict[str, str]) -> "tuple[int, Any]":
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode("ascii"),
                                 method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw, status = resp.read(), resp.status
    except urllib.error.HTTPError as exc:
        raw, status = exc.read(), exc.code
    except (urllib.error.URLError, OSError) as exc:
        raise SignInError(f"cannot reach Origin: {exc}") from exc
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, None


def _detail(payload: Any) -> str:
    return str(payload.get("detail") or "") if isinstance(payload, dict) else ""


@dataclass
class SignIn:
    """One window's sign-in: its key, the sessions it asked for, and their tokens."""
    origin: str
    store: Store
    post: Post = urllib_post
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.time
    _access: Dict[str, tuple] = field(default_factory=dict, repr=False)

    @property
    def endpoint(self) -> str:
        return self.origin.rstrip("/") + "/auth/token"

    def _signed(self, key: Key, typ: str, claims: dict) -> str:
        now = int(self.clock())
        return key.sign({"aud": self.endpoint, "iat": now, "exp": now + SIGNED_TTL,
                         "jti": secrets.token_urlsafe(16), **claims}, typ)

    # -- the window ------------------------------------------------------------------------
    def window_key(self, make: bool = False) -> Key:
        pem = self.store.get("window")
        if pem:
            return Key(pem)
        if not make:
            raise SignInError("this window is not signed in: run `agience-bridge login`")
        key = Key()
        self.store.set("window", key.pem)
        return key

    def grant_page(self, reach: List[str], actions: List[str], *, days: int = WINDOW_MAX_DAYS,
                   title: str = "agience-bridge") -> str:
        """The Origin page where the person approves this window's grant."""
        if not reach or not actions:
            raise SignInError("a window's grant names its collections and its actions")
        key = self.window_key(make=True)
        q = {"job": WINDOW_PREFIX + key.jkt, "reach": ",".join(reach),
             "actions": ",".join(actions), "days": str(max(1, min(WINDOW_MAX_DAYS, days))),
             "title": title}
        return self.origin.rstrip("/") + "/job-grant?" + urllib.parse.urlencode(q)

    def sign_out(self) -> dict:
        """End the window's grant at Origin, and with it every session's approval."""
        out: dict = {"revoked": "nothing"}
        pem = self.store.get("window")
        if pem:
            status, payload = self.post(self.origin.rstrip("/") + "/auth/agent-sessions/revoke",
                                        {"token": self._signed(Key(pem), "agent-revoke+jwt", {})})
            if status == 200 and isinstance(payload, dict):
                out = payload
            elif status != 403:          # 403: no live grant is left to end
                raise SignInError(f"Origin did not sign the window out ({status}): "
                                  f"{_detail(payload)}")
        for name in self.sessions():
            self._forget(name)
        self.store.delete("window")
        self.store.delete("sessions")
        return out

    # -- sessions --------------------------------------------------------------------------
    def sessions(self) -> List[str]:
        try:
            return list(json.loads(self.store.get("sessions") or "[]"))
        except ValueError:
            return []

    def _forget(self, name: str) -> None:
        for part in ("key", "approval"):
            self.store.delete(f"session.{name}.{part}")
        self._access.pop(name, None)

    def ask(self, name: str, *, agent: str, role: str, home: str, collections: List[str],
            actions: List[str], agent_id: Optional[str] = None,
            wait_for: float = 600.0) -> dict:
        """Ask for a session under the window's grant and keep its approval. While the person has
        not yet approved the window at Origin's page, ask again every few seconds."""
        window = self.window_key()
        session = Key()
        agent_claim = {"name": agent, "role": role, **({"id": agent_id} if agent_id else {})}
        started = self.clock()
        while True:
            ask = self._signed(window, "agent-ask+jwt", {
                "agent": agent_claim, "actions": sorted(set(actions)),
                "collections": sorted(set(collections) | {home}), "home": home,
                "cnf": {"jkt": session.jkt}})
            status, payload = self.post(self.endpoint, {
                "grant_type": EXCHANGE, "subject_token": ask, "subject_token_type": ASK_TYPE})
            if status == 200 and isinstance(payload, dict) and payload.get("access_token"):
                break
            detail = _detail(payload)
            if status == 403 and "no live agent window grant" in detail:
                if self.clock() - started >= wait_for:
                    raise SignInError("the window's grant was not approved at Origin in time")
                self.sleep(ASK_EVERY)
                continue
            raise SignInError(f"Origin refused the ask ({status}): {detail}")
        approval = payload["access_token"]
        self.store.set(f"session.{name}.key", session.pem)
        self.store.set(f"session.{name}.approval", approval)
        names = self.sessions()
        if name not in names:
            self.store.set("sessions", json.dumps(names + [name]))
        claims = claims_of(approval)
        return {"session": name, "agent": payload.get("agent") or claims.get("agent"),
                "until": claims.get("exp")}

    def approval(self, name: str) -> tuple:
        approval = self.store.get(f"session.{name}.approval")
        pem = self.store.get(f"session.{name}.key")
        if not approval or not pem:
            raise SignInError(f"no session {name}: run `agience-bridge start`")
        return approval, Key(pem), claims_of(approval)

    def agent(self, name: str) -> str:
        return str(self.approval(name)[2].get("agent") or "")

    def token(self, name: str) -> str:
        """A Mantle token for the session, exchanged again shortly before it ends."""
        held = self._access.get(name)
        if held and held[1] - REFRESH_BEFORE > self.clock():
            return held[0]
        approval, key, claims = self.approval(name)
        agent = str(claims.get("agent") or "")
        actor = self._signed(key, "JWT", {
            "iss": agent, "sub": agent,
            "subject_digest": hashlib.sha256(approval.encode("ascii")).hexdigest()})
        status, payload = self.post(self.endpoint, {
            "grant_type": EXCHANGE, "subject_token": approval,
            "subject_token_type": APPROVAL_TYPE, "actor_token": actor,
            "actor_token_type": "urn:ietf:params:oauth:token-type:jwt"})
        if status != 200 or not isinstance(payload, dict) or not payload.get("access_token"):
            raise SignInError(f"Origin refused the session's exchange ({status}): "
                              f"{_detail(payload)}; ask again with `agience-bridge start`")
        token = payload["access_token"]
        self._access[name] = (token, self.clock() + float(payload.get("expires_in") or 0))
        return token

    def end(self, name: str) -> dict:
        """End one session's approval at Origin, signed by the session's own key."""
        approval, key, claims = self.approval(name)
        status, payload = self.post(self.origin.rstrip("/") + "/auth/agent-sessions/revoke", {
            "token": self._signed(key, "agent-revoke+jwt", {
                "sub": claims.get("sub"), "grant": claims.get("job_grant"),
                "approval": claims.get("jti")})})
        self._forget(name)
        self.store.set("sessions", json.dumps([n for n in self.sessions() if n != name]))
        if status != 200:
            raise SignInError(f"Origin did not end the session ({status}): {_detail(payload)}")
        return payload if isinstance(payload, dict) else {}
