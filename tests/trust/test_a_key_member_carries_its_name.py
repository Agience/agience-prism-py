"""A key's member may carry a name: the role it gives the key on its resource (a queue's role).

The name is a key member's alone, as a target is an invite's: it is part of the grant's structure
and its entry, set when the member is made and never changed after. Naming a
member is giving the key that role, so only one who may make the member at all (Admin on the
resource) names it.
"""
from __future__ import annotations

import pytest

from prism.trust import reach, rules
from prism.trust.ledger import canonical_reach

ALL = ["create", "read", "update", "delete", "evict", "invoke", "add", "share", "admin"]


class _Replica(reach.MemoryReplica):
    def __init__(self, *a, keys=None, **kw):
        super().__init__(*a, **kw)
        self.keys = keys or {}

    def key(self, key_id):
        return self.keys.get(key_id)

    def job_grant(self, grant_id):
        return None


def _member(name=None, actions=("update",), state="active", grant_id="m1", key="k1"):
    body = {"kind": "grant", "grant_id": grant_id, "grantee_id": key, "grantee_type": "grant",
            "resource_id": "Q", "actions": list(actions), "effect": "allow", "state": state,
            "expires_at": None, "target": None, "max_claims": None}
    if name is not None:
        body["name"] = name
    return rules.normalise(body)


def _world(actions=ALL, prior=None):
    grants = {"own": reach.Grant(id="own", grantee_id="ann", grantee_type="user",
                                 resource_id="Q", actions=frozenset(actions), created_by="ann")}
    if prior is not None:
        grants[prior.id] = prior
    return reach.Reach(_Replica(grants=grants, nodes={"Q": {"created_by": "ann"}},
                                roots={"ann": {"root_id": "Q"}},
                                keys={"k1": {"created_by": "ann", "state": "active"}}))


def _page(actor="ann"):
    return rules.Context(actor=actor, kind=rules.ORIGIN_PAGE)


def test_a_member_s_name_is_kept_in_its_entry_and_its_grant():
    b = _member("role-triage")
    assert b["name"] == "role-triage"
    assert rules._grant_from_body(b).name == "role-triage"


def test_a_member_without_a_name_is_the_entry_it_always_was():
    b = _member()
    assert "name" not in b
    assert rules._grant_from_body(b).name is None


@pytest.mark.parametrize("bad", ["", " role", "role ", "a" * 129, "ro\nle", 7, None])
def test_a_name_is_a_short_plain_string(bad):
    body = dict(_member(), name=bad)
    with pytest.raises(rules.EntryRefused) as e:
        rules.normalise(body)
    assert e.value.status == 400


def test_only_a_key_member_has_a_name():
    body = dict(_member(), grantee_type="user", grantee_id="bob", name="role-triage")
    with pytest.raises(rules.EntryRefused, match="only a key's member has a name"):
        rules.normalise(body)


def test_the_name_is_not_in_the_reach_digest():
    """It opens nothing the member's actions do not, and a store may hold names for members made
    before the ledger that Origin never saw: the two sides' digests stay comparable."""
    assert canonical_reach([_member("role-triage")], []) == canonical_reach([_member()], [])


def test_the_key_s_maker_with_admin_names_a_member():
    assert rules._decide_grant(_world(), _page(), _member("role-triage"))


def test_one_without_admin_on_the_resource_names_no_member():
    """A key never carries a role its maker could not give: naming a member needs Admin there."""
    with pytest.raises(rules.EntryRefused):
        rules._decide_grant(_world(actions=["read", "update"]), _page(), _member("role-triage"))


def test_a_member_s_name_does_not_change():
    prior = rules._grant_from_body(_member("role-triage"))
    for renamed in (_member("role-admin"), _member()):
        with pytest.raises(rules.EntryRefused, match="name does not change") as e:
            rules._decide_grant(_world(prior=prior), _page(), renamed)
        assert e.value.status == 409


def test_a_named_member_is_revoked_with_its_name():
    prior = rules._grant_from_body(_member("role-triage"))
    assert rules._decide_grant(_world(prior=prior), _page(), _member("role-triage",
                                                                       state="revoked"))
