"""A grant key acts with its members. Mantle presents the key for the agent acting on it; the key's
id is the actor (kind `grant_key`), and what it reaches is what its member grants (held as
`grant`) allow, nothing of the person who minted it. A key is a token Mantle holds, so it changes no
grant without the person's proof, as any such token."""
from __future__ import annotations

import pytest

from prism.trust import reach, rules

KEY = "key-1"


class _History(rules.History):
    def created_in_batch(self, node, batch, actor):
        return None

    def derived_owner(self, node_id):
        return None


def _g(gid, who, kind, res, actions):
    return reach.Grant(id=gid, grantee_id=who, grantee_type=kind, resource_id=res,
                       actions=frozenset(actions), effect="allow", state="active",
                       expires_at=None, created_by="ann")


@pytest.fixture
def rc():
    """Ann holds everything on both collections; her key carries create on `log` only."""
    nodes = {n: {"created_by": "ann"} for n in ("log", "vault")}
    grants = {g.id: g for g in (
        _g("g-ann-log", "ann", "user", "log", sorted(reach.ACTIONS)),
        _g("g-ann-vault", "ann", "user", "vault", sorted(reach.ACTIONS)),
        _g("m-log", KEY, reach.KEY_MEMBER, "log", ["read", "create"]))}
    return reach.Reach(reach.MemoryReplica(nodes=nodes, roots={n: {} for n in nodes},
                                           grants=grants))


def _ctx(actor=KEY, kind=rules.GRANT_KEY):
    return rules.Context(actor=actor, kind=kind, history=_History())


def _edge(src, dst):
    return rules.normalise({"kind": "edge.add", "src": src, "dst": dst, "origin": True,
                            "propagate": None})


def test_a_key_reaches_what_its_members_allow_and_nothing_of_its_minter(rc):
    assert rc.reaches(KEY, "log", "create")
    assert not rc.reaches(KEY, "log", "delete")
    assert not rc.reaches(KEY, "vault", "read")


def test_a_key_creates_where_a_member_allows_it(rc):
    assert rules._DECIDE["edge.add"](rc, _ctx(), _edge("log", "new-1"))


def test_a_key_creates_nothing_where_no_member_reaches(rc):
    with pytest.raises(rules.EntryRefused):
        rules._DECIDE["edge.add"](rc, _ctx(), _edge("vault", "new-2"))


def test_a_key_makes_no_grant_without_the_person_s_proof(rc):
    body = rules.normalise({"kind": "grant", "grant_id": "g-new", "grantee_id": "bob",
                            "grantee_type": "user", "resource_id": "log", "actions": ["read"],
                            "effect": "allow", "state": "active", "expires_at": None,
                            "target": None, "max_claims": None})
    assert rules.GRANT_KEY in rules.MANTLE_HELD
    with pytest.raises(rules.EntryRefused):
        rules._DECIDE["grant"](rc, _ctx(), body)


def test_a_person_s_reach_is_the_same(rc):
    assert rc.reaches("ann", "vault", "read")
    assert not rc.reaches("ann", "nowhere", "read")


def test_the_grant_key_kind_is_one_of_the_ledger_s_credential_kinds():
    from prism.trust import ledger
    assert rules.GRANT_KEY in ledger.CREDENTIAL_KINDS
    assert rules.GRANT_KEY not in ledger.MANTLE_APPLIES, "Mantle made it; its feed does not apply it"
