"""Step-up approval by OpenID CIBA through the provider contract (`prism.trust.identity.ciba`), run
against a fake issuer (`MemoryCibaIssuer`): a request names the person and what they approve, and
its poll comes back approved, denied or timed out, never anything else."""
from __future__ import annotations

import json

import pytest

from prism.trust.identity import provider_for
from prism.trust.identity.ciba import (APPROVED, DENIED, PENDING, TIMED_OUT, Backchannel, Pending,
                                       StepUpError, StepUpRequest)
from prism.trust.identity.ciba_memory import MemoryCibaIssuer

PERSON = "person@example.invalid"


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def stand_up(**kw):
    clock = Clock()
    issuer = MemoryCibaIssuer(clock=clock, **kw)
    return issuer, Backchannel(issuer.AUTH, issuer.TOKEN, issuer, issuer.client_auth, clock=clock), clock


def ask(channel, **kw):
    return channel.request(StepUpRequest(login_hint=PERSON, binding_message="Run nightly report", **kw))


def test_the_request_names_the_person_and_what_they_approve():
    issuer, channel, _ = stand_up()
    details = [{"type": "agience_action", "action": "run_now", "artifact": "wf-1"}]
    pending = ask(channel, authorization_details=details)
    held = issuer.requests[pending.auth_req_id]
    assert held.login_hint == PERSON
    assert held.form["binding_message"] == "Run nightly report"
    assert json.loads(held.form["authorization_details"]) == details
    assert pending.interval == 5


def test_an_approval_settles_it_with_the_tokens_and_their_step_up_proof():
    issuer, channel, clock = stand_up()
    pending = ask(channel)
    assert channel.poll(pending).state == PENDING
    issuer.approve(pending.auth_req_id, acr="urn:example:step-up")
    out = channel.wait(pending, sleep=clock.sleep)
    assert out.state == APPROVED and out.approved
    assert out.tokens["access_token"] == f"at-{pending.auth_req_id}"
    assert out.tokens["id_token_claims"]["acr"] == "urn:example:step-up"


def test_a_denial_settles_it_as_denied():
    issuer, channel, clock = stand_up()
    pending = ask(channel)
    issuer.deny(pending.auth_req_id)
    out = channel.wait(pending, sleep=clock.sleep)
    assert out.state == DENIED and not out.approved and out.error == "access_denied"


def test_no_answer_before_its_expiry_times_it_out():
    issuer, channel, clock = stand_up(expires_in=30, interval=5)
    pending = ask(channel)
    out = channel.wait(pending, sleep=clock.sleep)
    assert out.state == TIMED_OUT and not out.approved
    # It polled each interval until the expiry and no further.
    assert issuer.requests[pending.auth_req_id].polls == 6


def test_the_issuer_saying_the_request_expired_times_it_out():
    issuer, channel, clock = stand_up(expires_in=30)
    pending = ask(channel)
    # The issuer's expiry comes before the one the service holds: its answer settles it.
    clock.now = issuer.requests[pending.auth_req_id].expires_at
    out = channel.poll(Pending(pending.auth_req_id, pending.expires_at + 60, pending.interval))
    assert out.state == TIMED_OUT and out.error == "expired_token"


def test_slow_down_lengthens_the_interval():
    issuer, channel, clock = stand_up(slow_down_after=1)
    pending = ask(channel)
    first = channel.poll(pending)
    assert first.state == PENDING and first.pending.interval == 5
    slowed = channel.poll(first.pending)
    assert slowed.state == PENDING and slowed.pending.interval == 10


def test_a_request_the_issuer_refuses_raises_with_its_reason():
    _, channel, _ = stand_up()
    with pytest.raises(StepUpError) as refused:
        channel.request(StepUpRequest(login_hint="nobody@example.invalid", binding_message="Run"))
    assert refused.value.error == "unknown_user_id" and refused.value.status == 400
    with pytest.raises(StepUpError):
        channel.request(StepUpRequest(login_hint=PERSON, binding_message=""))


def test_the_contract_gives_a_backchannel_only_where_the_provider_offers_ciba():
    issuer = MemoryCibaIssuer()
    generic = provider_for({"provider": "oidc", "issuer": "https://idp.example", "capabilities": ["ciba"],
                            "backchannel_authentication_endpoint": issuer.AUTH, "token_endpoint": issuer.TOKEN})
    channel = generic.backchannel(issuer, issuer.client_auth)
    assert (channel.auth_endpoint, channel.token_endpoint) == (issuer.AUTH, issuer.TOKEN)
    pending = channel.request(StepUpRequest(login_hint=PERSON, binding_message="Arm timer"))
    issuer.approve(pending.auth_req_id)
    assert channel.poll(pending).approved

    assert provider_for({"provider": "origin", "issuer": "https://origin.example"}).backchannel(
        issuer, issuer.client_auth) is None


def test_the_vendor_adapter_names_its_own_endpoints():
    custom = provider_for({"provider": "org", "org": "https://acme.idp.example"})
    assert custom.backchannel_endpoints() == ("https://acme.idp.example/oauth2/default/v1/bc/authorize",
                                              "https://acme.idp.example/oauth2/default/v1/token")
    org = provider_for({"provider": "org", "org": "https://acme.idp.example", "authorization_server": "org"})
    assert org.backchannel_endpoints() == ("https://acme.idp.example/oauth2/v1/bc/authorize",
                                           "https://acme.idp.example/oauth2/v1/token")
