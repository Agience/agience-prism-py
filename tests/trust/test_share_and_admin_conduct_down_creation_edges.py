"""Share and admin conduct down creation edges only (architecture §51): a root's owner shares and
administers what was made inside it through the root's grant, with no grant on the member. A
secondary containment edge never conducts them, so placing an artifact in a container gives the
container's holders no authority over its grants. An edge whose mask drops the action stops it, and
a deny on the way refuses it. Every other action a grant carries reaches the member through the
cone, so the actions a person may hand on from a member are the ones they reach it with."""
from __future__ import annotations

from prism.trust import reach

OWNER = ("create", "read", "update", "delete", "evict", "invoke", "add", "share", "admin")


def _grant(gid, who, on, actions=OWNER, effect="allow"):
    return reach.Grant(id=gid, grantee_id=who, grantee_type="user", resource_id=on,
                       actions=frozenset(actions), effect=effect)


def _world():
    """P owns root W. M was made in W, N in M. Q owns root V, and placed V's member Y in W by a
    secondary edge. L was made in W by a creation edge that conducts only read and update."""
    r = reach.MemoryReplica()
    e = r.edges
    e[("W", "M")] = {"origin": True, "propagate": None}
    e[("M", "N")] = {"origin": True, "propagate": None}
    e[("V", "Y")] = {"origin": True, "propagate": None}
    e[("W", "Y")] = {"origin": False, "propagate": None}
    e[("W", "L")] = {"origin": True, "propagate": ["read", "update"]}
    r.nodes.update({n: {"created_by": "P"} for n in "WMNL"})
    r.nodes.update({n: {"created_by": "Q"} for n in "VY"})
    r.grants["gW"] = _grant("gW", "P", "W")
    r.grants["gV"] = _grant("gV", "Q", "V")
    return r


def test_a_root_s_owner_shares_and_administers_what_was_made_inside_it():
    rc = reach.Reach(_world())
    for node in ("M", "N"):
        assert rc.has_any_action("P", node, "admin")
        assert rc.has_any_action("P", node, "share")
        assert rc.effective_actions("P", node) == frozenset(OWNER)


def test_a_secondary_edge_conducts_no_share_or_admin():
    rc = reach.Reach(_world())
    assert not rc.has_any_action("P", "Y", "share", "admin")
    assert rc.effective_actions("P", "Y") == frozenset(OWNER) - {"share", "admin"}
    assert rc.has_any_action("Q", "Y", "admin"), "the maker's own root still conducts it"


def test_an_edge_that_drops_the_action_stops_it():
    rc = reach.Reach(_world())
    assert not rc.has_any_action("P", "L", "share", "admin")
    assert rc.effective_actions("P", "L") == frozenset({"read", "update"})


def test_a_deny_on_the_chain_refuses_it():
    r = _world()
    r.grants["dM"] = _grant("dM", "P", "M", actions=("admin",), effect="deny")
    rc = reach.Reach(r)
    assert not rc.has_any_action("P", "N", "admin")
    assert rc.has_any_action("P", "N", "share")
    assert "admin" not in rc.effective_actions("P", "N")


def test_a_person_with_no_grant_above_holds_nothing():
    rc = reach.Reach(_world())
    assert not rc.has_any_action("Q", "M", "share", "admin", "read")
    assert rc.effective_actions("Q", "M") == frozenset()
