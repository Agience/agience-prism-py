"""An artifact's grant on another artifact is made on the person's proof for that one entry, as in
their Origin session, with the same caps: allow only, of create, read, update, invoke or add, by one
who reaches each on the child and Update on the parent. A token a node holds makes none without it."""
from __future__ import annotations

import pytest

from prism.trust import reach, rules

ALL = sorted(reach.ACTIONS)


class _History(rules.History):
    def created_in_batch(self, node, batch, actor):
        return None

    def derived_owner(self, node_id):
        return None


def _grant(gid, actions, *, child="child", parent="parent", effect="allow", state="active"):
    return rules.normalise({"kind": "grant", "grant_id": gid, "grantee_id": parent,
                            "grantee_type": rules.ARTIFACT_GRANTEE, "resource_id": child,
                            "actions": actions, "effect": effect, "state": state,
                            "expires_at": None, "target": None, "max_claims": None})


@pytest.fixture
def rc():
    """Ann holds everything on both; Bob holds update on the parent only."""
    nodes = {n: {"created_by": "ann"} for n in ("child", "parent")}
    grants = {gid: reach.Grant(id=gid, grantee_id=who, grantee_type="user", resource_id=res,
                               actions=frozenset(actions), effect="allow", state="active",
                               expires_at=None, created_by="ann")
              for gid, who, res, actions in (("g-ann-c", "ann", "child", ALL),
                                             ("g-ann-p", "ann", "parent", ALL),
                                             ("g-bob-p", "bob", "parent", ["read", "update"]))}
    return reach.Reach(reach.MemoryReplica(nodes=nodes, roots={n: {} for n in nodes},
                                           grants=grants))


def _decide(rc, entry, *, actor="ann", proved=True, kind="access"):
    ctx = rules.Context(actor=actor, kind=kind, person_proved=proved, history=_History())
    return rules._DECIDE["grant"](rc, ctx, entry)


def test_a_proved_artifact_grant_is_made_on_a_held_token(rc):
    assert _decide(rc, _grant("a1", ["read", "invoke"]))


def test_without_the_proof_a_held_token_makes_none(rc):
    with pytest.raises(rules.EntryRefused, match="session"):
        _decide(rc, _grant("a1", ["read"]), proved=False)


@pytest.mark.parametrize("action", ["delete", "evict", "share", "admin"])
def test_the_proof_does_not_lift_the_caps(rc, action):
    with pytest.raises(rules.EntryRefused, match="allow only"):
        _decide(rc, _grant("a1", ["read", action]))


def test_a_proved_deny_is_refused(rc):
    with pytest.raises(rules.EntryRefused):
        _decide(rc, _grant("a1", ["read"], effect="deny"))


def test_one_granted_on_the_parent_gains_nothing_on_the_child_by_it(rc):
    # Bob holds update on the parent but nothing on the child: he cannot make the grant, and the
    # artifact grant Ann made gives him no reach to the child.
    with pytest.raises(rules.EntryRefused, match="on the child"):
        _decide(rc, _grant("a1", ["read"]), actor="bob")
    rc.r.grants["a1"] = reach.Grant(id="a1", grantee_id="parent",
                                    grantee_type=rules.ARTIFACT_GRANTEE, resource_id="child",
                                    actions=frozenset(["read"]), effect="allow", state="active",
                                    expires_at=None, created_by="ann")
    assert not rc.reaches("bob", "child", "read")
