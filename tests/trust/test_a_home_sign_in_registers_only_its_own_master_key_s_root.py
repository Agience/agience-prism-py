"""A person's sign-in narrowed to `mantle:home` (mantle-login's, enrolling their home node)
registers the root of the person's own master key, as their own token would, and nothing else:
not another principal's root, not a grant. Ember's scopes register no root."""
from __future__ import annotations

import pytest

from prism.trust import reach, rules


class _History(rules.History):
    def created_in_batch(self, node, batch, actor):
        return None

    def derived_owner(self, node_id):
        return None


def _rc():
    return reach.Reach(reach.MemoryReplica(persons={"ann": ("ann@example.test", True),
                                                    "bob": ("bob@example.test", True)}))


def _ctx(scopes):
    return rules.Context(actor="ann", kind="narrowed", scopes=scopes, history=_History())


def _root(principal):
    return rules.normalise({"kind": "root", "principal_id": principal, "root_id": principal})


def test_it_registers_the_person_s_own_master_key_root():
    assert rules._decide_narrowed(_rc(), _ctx(("mantle:home",)), _root("ann"))


def test_it_registers_no_other_principal_s_root():
    with pytest.raises(rules.EntryRefused):
        rules._decide_narrowed(_rc(), _ctx(("mantle:home",)), _root("bob"))


def test_it_makes_no_grant():
    grant = rules.normalise({"kind": "grant", "grant_id": "g1", "grantee_id": "ann",
                             "grantee_type": "user", "resource_id": "ann", "actions": ["read"],
                             "effect": "allow", "state": "active", "expires_at": None,
                             "target": None, "max_claims": None})
    with pytest.raises(rules.EntryRefused):
        rules._decide_narrowed(_rc(), _ctx(("mantle:home",)), grant)


def test_ember_s_scopes_register_no_root():
    with pytest.raises(rules.EntryRefused):
        rules._decide_narrowed(_rc(), _ctx(("ember:memory", "ember:read")), _root("ann"))
