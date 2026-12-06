"""The operator's three widenings ask the ledger's past through a History, so a co-signer with no
database of Origin's answers them as Origin does."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from prism.trust import reach, rules


class _History(rules.History):
    def link_adder(self, src, dst):
        return "adder"

    def last_creation_parent(self, node):
        return "C"

    def non_person_principal(self, principal):
        return "sys"


class _Platform(rules.Platform):
    def system_principal_id(self):
        return "sys"


class _Replica(reach.MemoryReplica):
    def job_grant(self, grant_id):
        return None


@pytest.fixture
def platform(monkeypatch):
    monkeypatch.setattr(rules, "_PLATFORM", _Platform())


def _operator():
    return rules.Context(actor="op", kind="operator", history=_History())


def _edge(src, dst, origin, propagate=None):
    return rules.normalise({"kind": "edge.add", "src": src, "dst": dst, "origin": origin,
                            "propagate": propagate})


def _held(*actions):
    return {"g": reach.Grant(id="g", grantee_id="adder", grantee_type="user", resource_id="M",
                             actions=frozenset(actions))}


def _linked(*actions):
    return reach.Reach(_Replica(nodes={"C": {}, "M": {}}, grants=_held(*actions),
                                edges={("C", "M"): {"origin": False, "propagate": []}}))


def test_conducting_an_existing_link_asks_the_history(platform):
    rc = _linked("read", "update", "share", "admin")
    assert rules._decide_operator(rc, _operator(), _edge("C", "M", False, ["read", "update"]))


def test_a_conducted_link_carries_what_its_adder_s_link_would_and_never_share_or_admin(platform):
    rc = _linked("read", "update", "share", "admin")
    for wider in (None, ["read", "update", "share"], ["read", "update", "admin"]):
        with pytest.raises(rules.EntryRefused):
            rules._decide_operator(rc, _operator(), _edge("C", "M", False, wider))
    with pytest.raises(rules.EntryRefused):                   # narrower is not what it restates
        rules._decide_operator(rc, _operator(), _edge("C", "M", False, ["read"]))


def test_an_adder_without_share_conducts_nothing(platform):
    rc = _linked("read", "update", "admin")
    for mask in (None, ["read", "update"]):
        with pytest.raises(rules.EntryRefused):
            rules._decide_operator(rc, _operator(), _edge("C", "M", False, mask))


def test_link_mask_is_the_held_actions_less_share_and_admin_and_none_without_share():
    assert rules.link_mask(["admin", "share", "read", "update"]) == ["read", "update"]
    assert rules.link_mask(["read", "update", "admin"]) == []
    assert rules.link_mask([]) == []


def test_restoring_a_creation_edge_asks_the_history(platform):
    rc = reach.Reach(_Replica(nodes={"C": {}, "X": {}, "M": {"member": True}},
                              edges={("X", "M"): {"origin": False, "propagate": None}}))
    assert rules._decide_operator(rc, _operator(), _edge("C", "M", True))


def test_the_split_of_a_non_person_key_asks_the_history(platform):
    soon = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    b = rules.normalise({"kind": "job_grant", "grant_id": "j1", "job": rules.NON_PERSON_CUSTODY_JOB,
                         "principal": "P", "collections": [], "expires_at": soon,
                         "state": "active"})
    assert rules._decide_operator(reach.Reach(_Replica()), _operator(), b)


def test_with_neither_history_nor_store_they_are_refused(platform):
    rc = reach.Reach(_Replica(nodes={"C": {}, "M": {}},
                              edges={("C", "M"): {"origin": False, "propagate": []}}))
    with pytest.raises(rules.EntryRefused):
        rules._decide_operator(rc, rules.Context(actor="op", kind="operator"),
                               _edge("C", "M", False))


def test_a_platform_with_no_user_names_no_empty_principal(monkeypatch):
    monkeypatch.setattr(rules, "_PLATFORM", rules.Platform())
    assert "" not in rules.platform_principals()
