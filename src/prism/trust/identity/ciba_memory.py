"""A CIBA issuer kept in memory: the two endpoints of `prism.trust.identity.ciba`, answered from a dict.

It is a fake issuer, not a provider (it registers no kind), for tests and for any service a test
stands up. It is the `FormTransport` a `Backchannel` posts to: a request to `AUTH` takes the
person's request, a poll to `TOKEN` answers by CIBA Core section 11, and the test decides each
request with `approve` or `deny`, or lets it run past its expiry on the clock it is given.

    issuer = MemoryCibaIssuer(clock=lambda: now[0])
    channel = Backchannel(issuer.AUTH, issuer.TOKEN, issuer, issuer.client_auth)

Every request it took is kept in `requests`, with the form it came with, so a test reads what was
asked (the binding message, the details) and of whom.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from .ciba import APPROVED, DENIED, GRANT_TYPE, PENDING


@dataclass
class HeldRequest:
    """One request the issuer took: who it asks, what it asked with, and how it stands."""
    auth_req_id: str
    login_hint: str
    form: Dict[str, str]
    expires_at: float
    state: str = PENDING
    polls: int = 0
    claims: Dict[str, Any] = field(default_factory=dict)


class MemoryCibaIssuer:
    """A fake CIBA issuer that answers the standard's two endpoints from memory."""

    AUTH = "https://issuer.invalid/bc/authorize"
    TOKEN = "https://issuer.invalid/token"
    CLIENT_ID = "fake-client"

    def __init__(self, *, people: Tuple[str, ...] = ("person@example.invalid",), expires_in: int = 120,
                 interval: int = 5, clock: Callable[[], float] = time.time,
                 slow_down_after: Optional[int] = None):
        self.people = set(people)
        self.expires_in = expires_in
        self.interval = interval
        self.slow_down_after = slow_down_after
        self._clock = clock
        self.requests: Dict[str, HeldRequest] = {}

    def client_auth(self, endpoint: str) -> Mapping[str, str]:
        """The client's credentials as this issuer takes them."""
        return {"client_id": self.CLIENT_ID}

    # ── what the test decides ────────────────────────────────────────────────────────────────────
    def approve(self, auth_req_id: str, *, acr: str = "urn:example:step-up") -> None:
        held = self.requests[auth_req_id]
        held.state = APPROVED
        held.claims = {"acr": acr, "auth_time": int(self._clock()), "sub": held.login_hint}

    def deny(self, auth_req_id: str) -> None:
        self.requests[auth_req_id].state = DENIED

    # ── the endpoints ────────────────────────────────────────────────────────────────────────────
    def __call__(self, url: str, form: Mapping[str, str], *,
                 headers: Optional[Mapping[str, str]] = None) -> Tuple[int, Any]:
        if form.get("client_id") != self.CLIENT_ID:
            return 401, {"error": "invalid_client"}
        if url == self.AUTH:
            return self._authorize(form)
        if url == self.TOKEN:
            return self._token(form)
        return 404, None

    def _authorize(self, form: Mapping[str, str]) -> Tuple[int, Any]:
        if "openid" not in str(form.get("scope") or "").split():
            return 400, {"error": "invalid_scope"}
        hint = str(form.get("login_hint") or "")
        if hint not in self.people:
            return 400, {"error": "unknown_user_id"}
        if not form.get("binding_message"):
            return 400, {"error": "invalid_binding_message"}
        rid = uuid.uuid4().hex
        expires_in = int(form.get("requested_expiry") or self.expires_in)
        self.requests[rid] = HeldRequest(rid, hint, dict(form), self._clock() + expires_in)
        return 200, {"auth_req_id": rid, "expires_in": expires_in, "interval": self.interval}

    def _token(self, form: Mapping[str, str]) -> Tuple[int, Any]:
        if form.get("grant_type") != GRANT_TYPE:
            return 400, {"error": "unsupported_grant_type"}
        held = self.requests.get(str(form.get("auth_req_id") or ""))
        if held is None:
            return 400, {"error": "invalid_grant"}
        held.polls += 1
        if held.state == DENIED:
            return 400, {"error": "access_denied"}
        if self._clock() >= held.expires_at:
            return 400, {"error": "expired_token"}
        if held.state == APPROVED:
            return 200, {"access_token": f"at-{held.auth_req_id}", "token_type": "Bearer",
                         "expires_in": 300, "id_token_claims": dict(held.claims)}
        if self.slow_down_after is not None and held.polls > self.slow_down_after:
            return 400, {"error": "slow_down"}
        return 400, {"error": "authorization_pending"}


__all__ = ["HeldRequest", "MemoryCibaIssuer"]
