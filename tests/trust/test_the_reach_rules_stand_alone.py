"""The ledger's reach rules are the shared trust package's own: a co-signer other than Origin (the
authority service) decides by them with no node or Origin code beside it."""
from __future__ import annotations

import ast
from pathlib import Path

from prism.trust import reach


def test_the_rules_import_nothing_of_a_node_or_origin():
    tree = ast.parse(Path(reach.__file__).read_text(encoding="utf-8"))
    names = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    names |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not {m for m in names if m.split(".")[0] in ("origin", "mantle")}


def test_a_grant_s_mask_reads_its_actions_and_effect():
    g = reach.Grant(id="g", grantee_id="p", grantee_type="user", resource_id="r",
                    actions=frozenset({"read", "share"}))
    mask = reach.mask_of(g)
    assert mask.allows("read") and mask.allows("share") and not mask.allows("admin")


def test_a_platform_principal_is_never_a_root():
    replica = reach.MemoryReplica(roots={"system": {}, "W": {}})
    assert reach.Reach(replica).is_root("system") and reach.Reach(replica).is_root("W")
    rc = reach.Reach(replica, platform={"system"})
    assert not rc.is_root("system") and rc.is_root("W")
