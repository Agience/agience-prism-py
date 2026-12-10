"""A reach verdict reads only the subject's grants on the nodes its walks can meet: a subject that
holds many grants costs one verdict no more than one that holds a few, and the verdicts are the
ones a read of every grant gives."""
from __future__ import annotations

from prism.trust import reach

GRANTS = 20_000


class _Counting(reach.MemoryReplica):
    """A memory replica that counts how many grant rows each read returns."""

    full_reads = 0
    rows_read = 0

    def grants_held_by(self, grantee_id):
        rows = super().grants_held_by(grantee_id)
        self.full_reads += 1
        self.rows_read += len(rows)
        return rows

    def grants_held_by_on(self, grantee_id, resource_ids):
        rows = super().grants_held_by_on(grantee_id, resource_ids)
        self.rows_read += len(rows)
        return rows


def _grant(gid, who, on, actions=("read",), effect="allow", kind="user", by=""):
    return reach.Grant(id=gid, grantee_id=who, grantee_type=kind, resource_id=on,
                       actions=frozenset(actions), effect=effect, created_by=by)


def _world(replica):
    """W holds C (creation edge), C holds A; A also sits in S by a read-only edge. P holds read on
    W, a deny of read on S, and many grants on nodes elsewhere. D sits under C by a creation edge
    that conducts only `update`, so the deny walk meets C and the allow walk does not."""
    e = replica.edges
    e[("W", "C")] = {"origin": True, "propagate": None}
    e[("C", "A")] = {"origin": True, "propagate": None}
    e[("S", "A")] = {"origin": False, "propagate": ["read"]}
    e[("W", "B")] = {"origin": True, "propagate": None}
    e[("C", "D")] = {"origin": True, "propagate": ["update"]}
    e[("W", "X")] = {"origin": True, "propagate": None}
    replica.nodes.update({n: {"created_by": "P"} for n in "WCASBDX"})
    g = replica.grants
    g["gW"] = _grant("gW", "P", "W")
    g["gD"] = _grant("gD", "P", "C", actions=("update",))
    g["dX"] = _grant("dX", "P", "X", effect="deny")
    for i in range(GRANTS):
        g[f"n{i}"] = _grant(f"n{i}", "P", f"far-{i}")
    return replica


def test_the_verdicts_are_the_ones_a_full_read_gives():
    replica = _world(_Counting())
    rc = reach.Reach(replica)
    for node in ["W", "C", "A", "B", "D", "X", "far-7", "nowhere"]:
        for action in ["read", "update"]:
            full = rc._reach_by(node, action, *rc._allow_deny("P", action, None))
            assert rc.reach_grant("P", node, action) == full, (node, action)


def test_a_deny_up_a_creation_edge_that_does_not_conduct_still_holds():
    replica = _world(_Counting())
    replica.grants["dC"] = _grant("dC", "P", "C", effect="deny")
    rc = reach.Reach(replica)
    assert rc.reach_grant("P", "D", "read") is None
    assert rc.reach_grant("P", "B", "read") == "gW"


def test_one_verdict_reads_no_grant_but_those_above_the_node():
    replica = _world(_Counting())
    rc = reach.Reach(replica)
    assert rc.reach_grant("P", "A", "read") == "gW"
    assert replica.full_reads == 0
    assert replica.rows_read <= 3


def test_a_replica_with_no_cut_read_gets_the_same_verdict():
    class _Plain(reach.MemoryReplica):
        grants_held_by_on = property(lambda self: None)  # absent: Reach filters the full read

    replica = _world(_Plain())
    assert reach.Reach(replica).reach_grant("P", "A", "read") == "gW"
    assert reach.Reach(replica).reach_grant("P", "X", "read") is None


def test_a_grant_key_s_verdict_is_cut_alike():
    replica = _world(_Counting())
    replica.grants["kA"] = _grant("kA", "K", "W", kind=reach.KEY_MEMBER, by="P")
    replica.grants["kX"] = _grant("kX", "K", "X", kind=reach.KEY_MEMBER, by="P")
    replica.key = lambda kid: {"created_by": "P"} if kid == "K" else None
    rc = reach.Reach(replica)
    for node in ["A", "X", "B"]:
        full = rc._reach_by(node, "read", *rc._allow_deny("K", "read", None))
        assert rc.reach_grant("K", node, "read") == full, node
    assert rc.reach_grant("K", "A", "read") == "kA"
    assert rc.reach_grant("K", "X", "read") is None


def test_a_subject_with_few_grants_reads_them_all_and_walks_as_before():
    """Below `CUT_READ_AT` the walk up front costs more node reads than the one grant read it
    saves, so a subject with a few grants takes the plain path."""
    replica = reach.MemoryReplica()
    _world(replica)
    for i in range(GRANTS):
        del replica.grants[f"n{i}"]
    walked = []
    plain = reach.MemoryReplica.parents

    class _Edges(reach.MemoryReplica):
        def parents(self, node_id):
            walked.append(node_id)
            return plain(self, node_id)

        def grants_held_by_on(self, grantee_id, resource_ids):
            raise AssertionError("a subject with few grants is not read by the cut")

    few = _Edges(grants=replica.grants, edges=replica.edges, nodes=replica.nodes)
    rc = reach.Reach(few)
    assert rc.reach_grant("P", "A", "read") == "gW"
    now = list(walked)
    walked.clear()
    assert rc._reach_by("A", "read", *rc._allow_deny("P", "read", None)) == "gW"
    assert now == walked                       # the reads the plain path makes, no more


def test_a_key_acting_for_an_issuer_with_many_grants_reads_none_of_them_in_full(monkeypatch):
    """A grant key's members are each cut to what its issuer holds now (`_direct`, `denied_at`):
    for an issuer holding many grants that is read on the member's resource and the nodes above
    it, never as every grant the issuer holds."""
    def world():
        replica = _world(_Counting())
        replica.grants["kA"] = _grant("kA", "K", "W", kind=reach.KEY_MEMBER, by="P")
        replica.grants["kC"] = _grant("kC", "K", "C", actions=("read", "update"),
                                      kind=reach.KEY_MEMBER, by="P")
        replica.grants["kX"] = _grant("kX", "K", "X", kind=reach.KEY_MEMBER, by="P")
        replica.grants["dS"] = _grant("dS", "P", "S", effect="deny")
        replica.key = lambda kid: {"created_by": "P"} if kid == "K" else None
        return replica

    cases = [(n, a) for n in ["W", "C", "A", "B", "D", "X", "S"] for a in ["read", "update"]]
    monkeypatch.setattr(reach, "CUT_READ_AT", 10**9)
    plain = {c: reach.Reach(world()).reach_grant("K", *c) for c in cases}
    monkeypatch.setattr(reach, "CUT_READ_AT", 200)
    replica = world()
    rc = reach.Reach(replica)
    assert {c: rc.reach_grant("K", *c) for c in cases} == plain
    assert plain[("B", "read")] == "kA" and plain[("A", "read")] is None  # dS above A
    assert plain[("X", "read")] is None
    full_of_p = []
    orig = _Counting.grants_held_by

    def spy(self, grantee_id):
        full_of_p.append(grantee_id)
        return orig(self, grantee_id)

    monkeypatch.setattr(_Counting, "grants_held_by", spy)
    replica = world()
    rc = reach.Reach(replica)
    for c in cases:
        rc.reach_grant("K", *c)
    assert "P" not in full_of_p
