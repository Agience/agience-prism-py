"""Step-up approval by OpenID CIBA (Client-Initiated Backchannel Authentication Core 1.0), poll mode.

A service asks a person's identity provider to have the person approve one action on a device of
theirs, then polls until they approve, deny, or the request times out. The approved token's `acr`
and `auth_time` are the step-up proof the caller records. It speaks only the standard, so every
provider that offers `Capability.CIBA` is used the same way; a provider names its two endpoints
(`IdentityProvider.backchannel_endpoints`) and nothing else.

    channel = provider.backchannel(http, client_auth)
    pending = channel.request(StepUpRequest(login_hint=..., binding_message="Run nightly report"))
    outcome = channel.wait(pending)        # or channel.poll(pending), once per `pending.interval`
    if outcome.approved: ...               # outcome.tokens holds the provider's token response

`http` is a `FormTransport`: one form-encoded POST, answered as (status, parsed JSON body), so this
package imports no HTTP client. `client_auth(endpoint)` returns the form fields that authenticate
the client at that endpoint (a `client_id` and a private_key_jwt `client_assertion`, from
`agent_credentials.client_assertion`, or whatever the provider takes).

The poll answers map to outcomes by CIBA Core section 11: `authorization_pending` and `slow_down`
(the interval grows by 5 seconds) leave it pending, `access_denied` is a denial, and
`expired_token` is a time-out. A request past its `expires_in` times out here without another
call. Any other refusal raises `StepUpError`. `MemoryCibaIssuer` (in `.ciba_memory`) is a fake
issuer that answers the same way, for tests.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Tuple

#: The token request's grant type for a CIBA request (CIBA Core section 10.1).
GRANT_TYPE = "urn:openid:params:grant-type:ciba"
#: The poll interval when the provider names none (CIBA Core section 7.3).
DEFAULT_INTERVAL = 5
#: What `slow_down` adds to the interval (CIBA Core section 11).
SLOW_DOWN_STEP = 5

APPROVED, DENIED, TIMED_OUT, PENDING = "approved", "denied", "timed_out", "pending"


class StepUpError(RuntimeError):
    """A request or poll the provider refused for a reason that is no outcome: `error` is its
    OAuth error code, `status` its HTTP status (0 when none came back)."""

    def __init__(self, message: str, *, error: str = "", status: int = 0):
        super().__init__(message)
        self.error = error
        self.status = status


class FormTransport(Protocol):
    """One form-encoded POST to `url`. Returns (status, body), the body parsed from JSON (a dict, or
    None when empty). It raises only when no response came back; a refusal is a status."""

    def __call__(self, url: str, form: Mapping[str, str], *,
                 headers: Optional[Mapping[str, str]] = None) -> Tuple[int, Any]: ...


#: The form fields that authenticate the client at `endpoint`.
ClientAuth = Callable[[str], Mapping[str, str]]


@dataclass(frozen=True)
class StepUpRequest:
    """What the person is asked to approve. `login_hint` names them at the provider;
    `binding_message` is the short text shown on both screens, so they approve this action and no
    other; `authorization_details` (RFC 9396) carries the action's details for the provider to show."""
    login_hint: str
    binding_message: str
    scope: str = "openid"
    acr_values: Optional[str] = None
    authorization_details: Optional[List[Mapping[str, Any]]] = None
    requested_expiry: Optional[int] = None


@dataclass(frozen=True)
class Pending:
    """A request the provider took: poll it by `auth_req_id`, no sooner than every `interval`
    seconds, until `expires_at` (seconds since the epoch)."""
    auth_req_id: str
    expires_at: float
    interval: int = DEFAULT_INTERVAL


@dataclass(frozen=True)
class Outcome:
    """Where a request stands: `state` is approved, denied, timed_out or pending. An approval
    carries the provider's token response; a pending outcome carries the request to poll next."""
    state: str
    tokens: Mapping[str, Any] = field(default_factory=dict)
    pending: Optional[Pending] = None
    error: str = ""

    @property
    def approved(self) -> bool:
        return self.state == APPROVED

    @property
    def settled(self) -> bool:
        return self.state != PENDING


class Backchannel:
    """CIBA requests and polls at one provider's two endpoints, over `http`."""

    def __init__(self, auth_endpoint: str, token_endpoint: str, http: FormTransport,
                 client_auth: ClientAuth, *, clock: Callable[[], float] = time.time):
        self.auth_endpoint = auth_endpoint
        self.token_endpoint = token_endpoint
        self._http = http
        self._client_auth = client_auth
        self._clock = clock

    def request(self, req: StepUpRequest) -> Pending:
        """Send the request; returns what to poll. Raises `StepUpError` when the provider refuses
        it (an unknown person, a binding message it will not show, a client it does not trust)."""
        if not req.login_hint or not req.binding_message:
            raise StepUpError("a step-up request needs a login hint and a binding message")
        form: Dict[str, str] = {"scope": req.scope, "login_hint": req.login_hint,
                                "binding_message": req.binding_message}
        if req.acr_values:
            form["acr_values"] = req.acr_values
        if req.authorization_details:
            form["authorization_details"] = json.dumps(list(req.authorization_details), separators=(",", ":"))
        if req.requested_expiry:
            form["requested_expiry"] = str(int(req.requested_expiry))
        form.update(self._client_auth(self.auth_endpoint))
        status, body = self._http(self.auth_endpoint, form)
        body = body if isinstance(body, dict) else {}
        if status != 200 or not body.get("auth_req_id"):
            raise StepUpError(f"the provider refused the step-up request: {_said(body, status)}",
                              error=str(body.get("error") or ""), status=status)
        interval = int(body.get("interval") or DEFAULT_INTERVAL)
        return Pending(str(body["auth_req_id"]), self._clock() + float(body.get("expires_in") or 0), interval)

    def poll(self, pending: Pending) -> Outcome:
        """One poll of the token endpoint: the request's outcome, or pending with what to poll next."""
        if self._clock() >= pending.expires_at:
            return Outcome(TIMED_OUT, error="expired_token")
        form = {"grant_type": GRANT_TYPE, "auth_req_id": pending.auth_req_id}
        form.update(self._client_auth(self.token_endpoint))
        status, body = self._http(self.token_endpoint, form)
        body = body if isinstance(body, dict) else {}
        if status == 200 and body.get("access_token"):
            return Outcome(APPROVED, tokens=dict(body))
        err = str(body.get("error") or "")
        if err == "authorization_pending":
            return Outcome(PENDING, pending=pending, error=err)
        if err == "slow_down":
            return Outcome(PENDING, error=err, pending=Pending(pending.auth_req_id, pending.expires_at,
                                                               pending.interval + SLOW_DOWN_STEP))
        if err == "access_denied":
            return Outcome(DENIED, error=err)
        if err == "expired_token":
            return Outcome(TIMED_OUT, error=err)
        raise StepUpError(f"the provider refused the poll: {_said(body, status)}", error=err, status=status)

    def wait(self, pending: Pending, *, sleep: Callable[[float], None] = time.sleep) -> Outcome:
        """Poll every interval until the request settles; never past its expiry."""
        while True:
            out = self.poll(pending)
            if out.settled:
                return out
            pending = out.pending or pending
            sleep(pending.interval)


def _said(body: Mapping[str, Any], status: int) -> str:
    err = body.get("error") or f"HTTP {status}"
    desc = body.get("error_description")
    return f"{err} ({desc})" if desc else str(err)


__all__ = ["APPROVED", "Backchannel", "ClientAuth", "DENIED", "FormTransport", "GRANT_TYPE", "Outcome",
           "PENDING", "Pending", "StepUpError", "StepUpRequest", "TIMED_OUT"]
