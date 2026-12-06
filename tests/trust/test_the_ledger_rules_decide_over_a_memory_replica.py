"""The ledger's rules are the shared trust package's own: a co-signer other than Origin decides an
entry by them over its own replica, its own History and its own Platform, with no node or Origin
code beside it."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from prism.trust import reach, rules

ALL = sorted(reach.ACTIONS)


class _History(rules.History):
    def __init__(self, made=None):
        self.made = made or {}

    def created_in_batch(self, node, batch, actor):
        return self.made.get((node, batch, actor))

    def derived_owner(self, node_id):
        return None


def _grant(gid, grantee, resource, actions, **kw):
    body = {"kind": "grant", "grant_id": gid, "grantee_id": grantee, "grantee_type": "user",
            "resource_id": resource, "actions": actions, "effect": "allow", "state": "active",
            "expires_at": None, "target": None, "max_claims": None}
    body.update(kw)
    return rules.normalise(body)


def _replica(**kw):
    return reach.Reach(reach.MemoryReplica(**kw))


def test_the_rules_import_nothing_of_a_node_or_origin():
    tree = ast.parse(Path(rules.__file__).read_text(encoding="utf-8"))
    names = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    names |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not {m for m in names if m.split(".")[0] in ("origin", "mantle")}


def test_a_body_with_a_field_the_kind_does_not_carry_is_refused():
    with pytest.raises(rules.EntryRefused):
        rules.normalise({"kind": "edge.remove", "src": "a", "dst": "b", "extra": 1})


def test_a_grant_on_what_the_ledger_has_never_seen_is_refused():
    ctx = rules.Context(actor="ann", history=_History())
    with pytest.raises(rules.EntryRefused):
        rules._DECIDE["grant"](_replica(), ctx, _grant("g1", "bob", "nowhere", ["read"]))


def test_the_creator_s_grant_stands_on_the_history_of_its_batch():
    rc = _replica(nodes={"r1": {"created_by": "ann"}}, roots={"r1": {}},
                  persons={"ann": ("ann@example.test", True)})
    made = _History({("r1", "b1", "ann"): "root"})
    ctx = rules.Context(actor="ann", batch="b1", history=made)
    assert rules._DECIDE["grant"](rc, ctx, _grant("g1", "ann", "r1", ALL))
    other = rules.Context(actor="ann", batch="b2", history=made)
    with pytest.raises(rules.EntryRefused):
        rules._DECIDE["grant"](rc, other, _grant("g1", "ann", "r1", ALL))


def test_with_no_history_given_or_installed_the_rules_say_so(monkeypatch):
    monkeypatch.setattr(rules, "_HISTORY_OVER", None)
    with pytest.raises(LookupError):
        rules._history(rules.Context(actor="ann"))


def test_with_no_platform_installed_the_platform_knows_no_server_and_refuses_custody(monkeypatch):
    monkeypatch.setattr(rules, "_PLATFORM", rules.Platform())
    assert not rules._known_server("agience-server-anything")
    assert rules._platform().custody_refusal()
    assert rules.platform_operators_id() is None
