"""A grant key acts for the person who minted it, so it holds no more than they hold now: each of
its members is cut to what the issuer holds on that resource now, and the issuer's denies are the
key's too. Origin co-signs a key's change by this reach, as Mantle bounds the key at access
(`grant_key_service._as_held_now`), so a node that skipped its own bound gets nothing co-signed."""
from __future__ import annotations

from prism.trust import reach

ALL = frozenset(reach.ACTIONS)


class _Replica(reach.MemoryReplica):
    def __init__(self, *a, keys=None, **kw):
        super().__init__(*a, **kw)
        self.keys = keys or {}

    def key(self, key_id):
        return self.keys.get(key_id)


def _g(gid, who, res, actions, effect="allow", kind="user"):
    return reach.Grant(id=gid, grantee_id=who, grantee_type=kind, resource_id=res,
                       actions=frozenset(actions), effect=effect, created_by="ann")


def _world(*extra, issuer_holds=ALL):
    grants = [_g("own", "ann", "P", issuer_holds),
              _g("m1", "k1", "P", ["create", "read"], kind=reach.KEY_MEMBER), *extra]
    return reach.Reach(_Replica(grants={g.id: g for g in grants},
                                edges={("P", "C"): {"origin": True, "propagate": None}},
                                nodes={"P": {"created_by": "ann"}, "C": {"created_by": "ann"}},
                                keys={"k1": {"created_by": "ann", "state": "active"}}))


def test_a_key_reaches_what_its_members_carry_while_its_issuer_holds_it():
    rc = _world()
    assert rc.reaches("k1", "P", "create") and rc.reaches("k1", "C", "create")
    assert not rc.reaches("k1", "P", "update")                  # no member carries it


def test_a_right_its_issuer_lost_is_lost_to_the_key():
    rc = _world(issuer_holds=ALL - {"create"})
    assert not rc.reaches("k1", "P", "create") and not rc.reaches("k1", "C", "create")
    assert rc.reaches("k1", "P", "read")
    assert not rc.has_any_action("k1", "P", "create")
    assert rc.effective_actions("k1", "P") == frozenset({"read"})


def test_an_issuer_s_deny_on_the_resource_binds_the_key():
    rc = _world(_g("d1", "ann", "P", ["create"], effect="deny"))
    assert not rc.reaches("k1", "P", "create") and rc.reaches("k1", "P", "read")


def test_an_issuer_s_deny_below_the_resource_binds_the_key_there():
    rc = _world(_g("d1", "ann", "C", ["create"], effect="deny"))
    assert rc.reaches("k1", "P", "create")
    assert not rc.reaches("k1", "C", "create") and rc.denied_at("k1", "C", "create")


def test_a_key_whose_issuer_the_record_does_not_name_carries_no_allow():
    rc = _world()
    rc.r.keys["k1"] = {"created_by": "", "state": "active"}
    assert not rc.reaches("k1", "P", "read")


def test_a_person_s_reach_is_read_as_before():
    rc = _world(_g("d1", "ann", "C", ["create"], effect="deny"))
    assert rc.reaches("ann", "P", "create") and not rc.reaches("ann", "C", "create")
