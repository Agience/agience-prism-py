"""Who may make each change to the authority ledger: the rules every co-signer decides an entry by
(Origin, and the authority service when a node names one), kept here once so no two co-signers can
drift.

The rules read three things and nothing else:

  * the replica, through `prism.trust.reach.Reach`: who reaches what now;
  * the ledger's past, through a `History` the co-signer gives on the `Context` (or installs with
    `install_history`): who owns a derived id, how a node came into being, the last link of a
    provider identity;
  * the platform's facts, through the `Platform` the co-signer installs (`install_platform`): its
    own principals, the servers it knows, and whether custody may run.

Each `_decide_*` takes the replica, the context and the normalised body (`normalise`), and returns
a short reason the change is allowed, None when it changes nothing, or raises `EntryRefused`. The
dispatch by entry kind is `_DECIDE`; the co-signer chooses the rule set by the credential kind
(`Context.kind`) and keeps whatever needs its own store (compensation, background restatement).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from prism.trust.ledger import LEDGER_VERSION, target_digest
from prism.trust.reach import ACTIONS, Grant, Mask, Reach, unexpired


# -- what the rules ask of the co-signer -----------------------------------------------------------

class History:
    """What the rules ask of the ledger's past. Each co-signer answers from its own store."""

    def derived_owner(self, node_id: str) -> Optional[str]:
        """The person a derived id (`derived_ids`) belongs to, or None."""
        raise NotImplementedError

    def last_link(self, provider: str, subject: str):
        """The latest link entry for this provider identity, or None. It carries `.body` (the
        entry body as JSON text)."""
        raise NotImplementedError

    def link_adder(self, src: str, dst: str) -> str:
        """Whoever added the edge src -> dst, or "" (unknown)."""
        raise NotImplementedError

    def last_creation_parent(self, node: str) -> Optional[str]:
        """The collection the node's latest creation edge came from, or None."""
        raise NotImplementedError

    def non_person_principal(self, principal: str) -> str:
        """The system principal holding this non-person key principal; raises `EntryRefused`
        when there is none."""
        raise NotImplementedError

    def created_in_batch(self, node: str, batch: str, actor: str) -> Optional[str]:
        """How `node` came into being in this submission batch by this actor: "root" or "edge"
        (its creation edge), or None."""
        raise NotImplementedError


class Platform:
    """The platform facts the rules read. With none installed, the platform knows no server, has no
    principals of its own, and refuses custody."""

    def known_server(self, name: str) -> bool:
        return False

    def platform_user_id(self) -> str:
        return ""

    def system_principal_id(self) -> Optional[str]:
        return None

    def instance_namespace(self):
        return None

    def custody_refusal(self) -> Optional[str]:
        return "no platform is installed"

    def checks_grantees(self) -> bool:
        """Whether a new grant must name someone the platform knows. A co-signer with no person
        table answers False: a grant to an id no one can present opens nothing."""
        return True


_PLATFORM: Platform = Platform()
_HISTORY_OVER: Optional[Callable[[object], History]] = None


def install_platform(platform: Platform) -> None:
    global _PLATFORM
    _PLATFORM = platform


def install_history(over: Callable[[object], History]) -> None:
    """How to make a History over a context's store, for a context that carries none."""
    global _HISTORY_OVER
    _HISTORY_OVER = over


def _platform() -> Platform:
    return _PLATFORM


def _history(ctx: "Context") -> History:
    given = getattr(ctx, "history", None)
    if given is not None:
        return given
    if _HISTORY_OVER is None:
        raise LookupError("the rules need a History: give one on the Context or install one")
    return _HISTORY_OVER(getattr(ctx, "db", None))


def _has_history(ctx: "Context") -> bool:
    """Whether the ledger's past can be asked: a History given, or a store to make one over."""
    return getattr(ctx, "history", None) is not None or getattr(ctx, "db", None) is not None


def _created_in_batch(ctx: "Context", node: str) -> Optional[str]:
    """How `node` came into being in this submission batch, by this actor: "root" or "edge"
    (its creation edge), or None. `created_by` grants nothing (architecture §51); a creator's
    rights are the creation grant co-signed in the same batch as the creation."""
    if not ctx.batch:
        return None
    return _history(ctx).created_in_batch(node, ctx.batch, ctx.actor)


# -- the rules -------------------------------------------------------------------------------------

#: How fresh a new key principal's recorded creation must be.
ROOT_FRESHNESS_MINUTES = 10


_MAX_ID = 128


#: States that mean a grant confers nothing.
_ACTIVE = "active"
#: A grant or revoke request: it confers nothing until applied (`_request`).
_REQUESTED = "requested"
#: A request withdrawn or turned down; it confers nothing.
_REFUSED = "refused"


class EntryRefused(Exception):
    """The entry is not appended. `status` is the HTTP answer: 400 malformed, 403 not permitted,
    409 conflicts with the replica."""

    def __init__(self, message: str, status: int = 403) -> None:
        super().__init__(message)
        self.status = status


_FIELDS = {
    "grant": {"grant_id", "grantee_id", "grantee_type", "resource_id", "actions", "effect",
              "state", "expires_at", "target", "max_claims"},
    "edge.add": {"src", "dst", "origin", "propagate"},
    "edge.remove": {"src", "dst"},
    "root": {"principal_id", "root_id"},
    # Retired ("It's not a drop key. It's a grant with Add rights and nothing
    # else."): no new one is taken; one already in the chain still verifies, and applies nothing.
    "drop_key": {"collection_id", "public"},
    # The operator's: a root or node someone planted, cleared so its id can be created again.
    "root.retire": {"principal_id"},
    # A named background job's own narrow authority: see `_decide_job_grant`.
    "job_grant": {"grant_id", "job", "principal", "collections", "expires_at", "state"},
    # A grant key: a bearer credential the person mints at Origin's own page.
    # `token_hash` is sha256 of the `agk_` token, shown once and stored nowhere; `hint` its
    # non-secret tail. What it reaches is its members: `grant` entries whose grantee (type
    # `grant`) is this key's `grant_id`. `agent` names the agent it is for (FR-028).
    "key": {"grant_id", "token_hash", "hint", "name", "expires_at", "state"},
    # Retired (rotate a charged root's key, do not confirm it): no new one is
    # taken; one already in the chain still verifies and replays, and opens nothing.
    "root.confirm_empty": {"principal_id"},
    # A principal link: a provider identity (`provider`, `subject`) joined to an existing person,
    # `state` linked or unlinked. Origin appends it itself when the person proves the account by
    # a step-up (`link_claims`), so Origin and Mantle agree on who the provider's subject is. It
    # changes no reach: the person keeps their own id, and with it their grants and keys.
    "link": {"principal_id", "provider", "subject", "state"},
}


#: A link entry's states.
KINDS = frozenset(_FIELDS)

LINK_STATES = frozenset({"linked", "unlinked"})


#: Fields an entry may carry beyond `_FIELDS`, kept in its body only when given, so an entry made
#: before the field existed hashes as it did. A job grant's `reach`: the ids a
#: timer's delegation may touch, and nothing outside them. Its `actions`: the most an agent window's
#: sessions may do there (FR-032).
_OPTIONAL: Dict[str, frozenset] = {"job_grant": frozenset({"reach", "actions"}),
                                   "key": frozenset({"agent"}),
                                   # A key member's name: the role it gives the key there.
                                   "grant": frozenset({"name"})}

#: The longest name a key member carries.
MEMBER_NAME_MAX = 128


TARGET_KINDS = frozenset({"user_id", "email", "domain"})


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _id(body: dict, key: str) -> str:
    v = body.get(key)
    if not isinstance(v, str) or not v or len(v) > _MAX_ID:
        raise EntryRefused(f"{key} must be a non-empty string of at most {_MAX_ID}", 400)
    return v


def _actions(value: Any, key: str) -> List[str]:
    if not isinstance(value, list) or not all(isinstance(a, str) for a in value):
        raise EntryRefused(f"{key} must be a list of action names", 400)
    unknown = sorted(set(value) - set(ACTIONS))
    if unknown:
        raise EntryRefused(f"{key} names actions outside CRUDEASIO: {unknown}", 400)
    return [a for a in ACTIONS if a in set(value)]          # CRUDEASIO order, no repeats


def _canonical_time(value: str) -> str:
    """An expiry in its one stored form (review 18): UTC, ISO-8601."""
    return parse_time(value).astimezone(timezone.utc).isoformat()


def normalise(body: Any, *, canonical_times: bool = True) -> dict:
    """The entry body in its one canonical shape, or `EntryRefused` (400). Each expiry is stored
    as UTC ISO-8601 (review 18), so Origin and Mantle read one value one way. With
    `canonical_times=False` an expiry is kept as given (still checked): the shape a submission's
    body digest is taken over, and the one an entry stored before review 18 was stored in."""
    if not isinstance(body, dict):
        raise EntryRefused("an entry is an object", 400)
    kind = body.get("kind")
    if kind not in _FIELDS:
        raise EntryRefused(f"unknown entry kind {kind!r}", 400)
    extra = sorted(set(body) - _FIELDS[kind] - _OPTIONAL.get(kind, frozenset()) - {"kind"})
    missing = sorted(_FIELDS[kind] - set(body))
    if extra or missing:
        raise EntryRefused(f"a {kind} entry has exactly {sorted(_FIELDS[kind])}; extra {extra}, "
                           f"missing {missing}", 400)
    out: Dict[str, Any] = {"kind": kind}
    if kind == "grant":
        for k in ("grant_id", "grantee_id", "grantee_type", "resource_id"):
            out[k] = _id(body, k)
        out["actions"] = _actions(body["actions"], "actions")
        effect = str(body["effect"] or "").strip().lower()
        if effect not in ("allow", "deny"):
            raise EntryRefused("effect is allow or deny", 400)
        out["effect"] = effect
        state = body["state"]
        if not isinstance(state, str) or not state or len(state) > 32:
            raise EntryRefused("state must be a short string", 400)
        out["state"] = state
        exp = body["expires_at"]
        if exp is not None and (not isinstance(exp, str) or len(exp) > 64):
            raise EntryRefused("expires_at is an ISO time or null", 400)
        if exp:
            try:
                parse_time(exp)
            except ValueError:
                raise EntryRefused("expires_at is not an ISO-8601 time", 400) from None
        out["expires_at"] = (_canonical_time(exp) if canonical_times else exp) if exp else None
        target = body["target"]
        if target is not None:
            if (not isinstance(target, dict) or set(target) != {"kind", "digest"}
                    or target["kind"] not in TARGET_KINDS
                    or not isinstance(target["digest"], str) or len(target["digest"]) != 64):
                raise EntryRefused("target is {kind: user_id|email|domain, digest} or null", 400)
            if out["grantee_type"] != "invite":
                raise EntryRefused("only an invite has a target", 400)
            target = {"kind": target["kind"], "digest": target["digest"]}
        out["target"] = target
        mc = body["max_claims"]
        if mc is not None and (not isinstance(mc, int) or isinstance(mc, bool) or mc < 0):
            raise EntryRefused("max_claims is a non-negative integer or null", 400)
        if mc is not None and out["grantee_type"] != "invite":
            raise EntryRefused("only an invite has a claim limit", 400)
        out["max_claims"] = mc
        if "name" in body:
            name = body["name"]
            if (not isinstance(name, str) or not name.strip() or len(name) > MEMBER_NAME_MAX
                    or name != name.strip() or any(ord(c) < 32 for c in name)):
                raise EntryRefused(f"a name is a string of 1 to {MEMBER_NAME_MAX} characters, "
                                   "with no surrounding space or control character", 400)
            if out["grantee_type"] != "grant":
                raise EntryRefused("only a key's member has a name", 400)
            out["name"] = name
    elif kind in ("edge.add", "edge.remove"):
        out["src"], out["dst"] = _id(body, "src"), _id(body, "dst")
        if out["src"] == out["dst"]:
            raise EntryRefused("an edge joins two different nodes", 400)
        if kind == "edge.add":
            if not isinstance(body["origin"], bool):
                raise EntryRefused("origin is a boolean", 400)
            out["origin"] = body["origin"]
            prop = body["propagate"]
            out["propagate"] = None if prop is None else _actions(prop, "propagate")
    elif kind == "drop_key":
        out["collection_id"] = _id(body, "collection_id")
        pub = body["public"]
        try:
            raw = base64.b64decode(pub, validate=True) if isinstance(pub, str) else b""
        except (ValueError, TypeError):
            raw = b""
        if len(raw) != 32:
            raise EntryRefused("public is a base64 X25519 public key", 400)
        out["public"] = base64.b64encode(raw).decode("ascii")
    elif kind in ("root.retire", "root.confirm_empty"):
        out["principal_id"] = _id(body, "principal_id")
    elif kind == "link":
        out["principal_id"] = _id(body, "principal_id")
        for k in ("provider", "subject"):
            v = body[k]
            if not isinstance(v, str) or not v.strip() or len(v) > 256:
                raise EntryRefused(f"{k} is a non-empty string of at most 256", 400)
            out[k] = v.strip()
        if body["state"] not in LINK_STATES:
            raise EntryRefused(f"state is one of {sorted(LINK_STATES)}", 400)
        out["state"] = body["state"]
    elif kind == "key":
        out["grant_id"] = _id(body, "grant_id")
        th = body["token_hash"]
        if not isinstance(th, str) or not re.fullmatch(r"[0-9a-f]{64}", th):
            raise EntryRefused("token_hash is a sha256 hex digest", 400)
        out["token_hash"] = th
        for k, most in (("hint", 16), ("name", 200)):
            v = body[k]
            if not isinstance(v, str) or not v.strip() or len(v) > most:
                raise EntryRefused(f"{k} is a non-empty string of at most {most}", 400)
            out[k] = v.strip()
        exp = body["expires_at"]
        try:
            parse_time(exp) if isinstance(exp, str) else (_ for _ in ()).throw(ValueError())
        except ValueError:
            raise EntryRefused("expires_at is an ISO-8601 time", 400) from None
        out["expires_at"] = _canonical_time(exp) if canonical_times else exp
        if body["state"] not in (_ACTIVE, "revoked"):
            raise EntryRefused("a key's state is active or revoked", 400)
        out["state"] = body["state"]
        agent = body.get("agent")
        if agent is not None:
            if not isinstance(agent, str) or not agent.strip() or len(agent) > 200:
                raise EntryRefused("agent is a non-empty string of at most 200", 400)
            out["agent"] = agent.strip()
    elif kind == "job_grant":
        out["grant_id"], out["principal"] = _id(body, "grant_id"), _id(body, "principal")
        job = body["job"]
        if not isinstance(job, str) or not _JOB_NAME.fullmatch(job):
            raise EntryRefused("job is a dotted name of letters, digits, '-' and '_'", 400)
        out["job"] = job
        cols = body["collections"]
        if not isinstance(cols, list) or not all(isinstance(c, str) and c and len(c) <= _MAX_ID
                                                 for c in cols) or len(cols) > 64:
            raise EntryRefused("collections is a list of at most 64 ids", 400)
        out["collections"] = sorted(set(cols))
        reach_ids = body.get("reach")
        if reach_ids is not None:
            if (not isinstance(reach_ids, list) or len(reach_ids) > 64 or not all(
                    isinstance(r, str) and r and len(r) <= _MAX_ID for r in reach_ids)):
                raise EntryRefused("reach is a list of at most 64 ids", 400)
            if reach_ids:
                out["reach"] = sorted(set(reach_ids))
        if body.get("actions") is not None:
            acts = _actions(body["actions"], "actions")
            if acts:
                out["actions"] = sorted(acts)
        exp = body["expires_at"]
        try:
            parse_time(exp) if isinstance(exp, str) else (_ for _ in ()).throw(ValueError())
        except ValueError:
            raise EntryRefused("expires_at is an ISO-8601 time", 400) from None
        out["expires_at"] = _canonical_time(exp) if canonical_times else exp
        if body["state"] not in (_ACTIVE, "revoked"):
            raise EntryRefused("a job grant's state is active or revoked", 400)
        out["state"] = body["state"]
    else:
        out["principal_id"], out["root_id"] = _id(body, "principal_id"), _id(body, "root_id")
    return out


#: A job's name: `platform.reindex`, `ledger.retry`.
_JOB_NAME = re.compile(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,7}")


#: How long a job grant may run before it is granted again.
JOB_GRANT_MAX_DAYS = 30


#: How long a grant key may live.
KEY_MAX_DAYS = 90


#: A timer's job: `lumen.timer.<timer id>`. Its grant names a `reach`, the person's own key and no
#: collection; the delegations minted under it are narrowed to Lumen or Crystal and carry the reach
#: (`job_reach`), and it never releases a key share (BUG-024/BUG-035).
TIMER_JOB_PREFIX = "lumen.timer."


#: A workflow's one run, now (Run now takes a one-shot grant): `lumen.run.<workflow
#: id>.<nonce>`. As a timer's, it names a `reach` over the person's own key and no collection; it
#: ends within `RUN_GRANT_MAX_MINUTES`, and only one delegation is ever minted under it, to Crystal.
RUN_JOB_PREFIX = "lumen.run."


RUN_GRANT_MAX_MINUTES = 15


#: An agent window's standing grant (FR-032): `agent.window.<jkt>`, where `jkt` is the RFC 7638
#: thumbprint of the key the window made at sign-in. It names a `reach` (the collections its
#: sessions may work in) and `actions` (the most they may do there), over the person's own key and
#: no collection, for at most `AGENT_WINDOW_MAX_DAYS`. Only that key signs a session's ask under it,
#: and it never releases a key share.
AGENT_WINDOW_PREFIX = "agent.window."


AGENT_WINDOW_MAX_DAYS = 7


#: What an agent window's sessions may ever be granted: never delete, evict, share or admin.
AGENT_WINDOW_ACTIONS = frozenset({"create", "read", "update", "invoke", "add"})


def is_agent_window_job(job: str) -> bool:
    return str(job or "").startswith(AGENT_WINDOW_PREFIX)


def is_reach_job(job: str) -> bool:
    """A job that runs on a reach the person approved: a timer's, or a workflow's one run."""
    return str(job or "").startswith((TIMER_JOB_PREFIX, RUN_JOB_PREFIX))


def entry_hash(*, seq: int, prev_hash: str, body: dict, actor: str, credential_kind: str,
               credential_ref: str, bootstrap: bool, compensates: Optional[int], kid: str,
               claimed_from: Optional[str] = None) -> str:
    """SHA-256 of the canonical envelope: what every co-signer signs and chains on."""
    envelope = {"v": LEDGER_VERSION, "seq": seq, "prev": prev_hash, "body": body,
                "actor": actor, "credential_kind": credential_kind,
                "credential_ref": credential_ref, "bootstrap": bool(bootstrap),
                "compensates": compensates, "kid": kid, "claimed_from": claimed_from}
    return hashlib.sha256(canonical(envelope).encode("utf-8")).hexdigest()


def body_digest(body: dict) -> str:
    """SHA-256 of the canonical body: what Mantle's service token for a submission names."""
    return hashlib.sha256(canonical(normalise(body, canonical_times=False)).encode("utf-8")
                          ).hexdigest()


@dataclass
class Context:
    """Who is asking and how: the actor (credential subject), the credential kind, and what the
    submission carries besides the body."""

    actor: str
    kind: str = "access"
    ref: str = ""
    bootstrap: bool = False
    proof: Optional[dict] = None
    compensates: Optional[int] = None
    #: The submission batch (one Mantle operation), and the database, for the creation rule.
    batch: Optional[str] = None
    db: Optional[object] = field(default=None, repr=False)
    #: Filled by the claim rule: the invite this grant spends.
    claimed_from: Optional[str] = field(default=None)
    #: Filled by the compensation rule: the withdrawn entry's row as it was before (`prior_state`).
    restored: Optional[dict] = field(default=None)
    #: The operator settling an unconfirmed entry (`resolve_unconfirmed`), which may lift a deny.
    settle: bool = False
    #: The operator retiring a planted root (`retire_root`): its own denies go with it.
    retiring: Optional[str] = None
    #: The person proved this grant change in their own Origin session (`grant_proof`), so a
    #: token Mantle holds carries it.
    person_proved: bool = False
    #: What the rules ask of the ledger's past (`History`); one over `db` when not given.
    history: Optional[object] = field(default=None, repr=False)
    #: A narrowed delegation's scopes (kind `narrowed`): what Ember may do for its person.
    scopes: tuple = ()
    #: A background delegation's collections, as its job grant lists them (review 16).
    collections: tuple = ()


def _grant_from_body(b: dict, created_by: str = "") -> Grant:
    t = b.get("target") or {}
    return Grant(id=b["grant_id"], grantee_id=b["grantee_id"], grantee_type=b["grantee_type"],
                 resource_id=b["resource_id"], actions=frozenset(b["actions"]),
                 effect=b["effect"], state=b["state"], expires_at=b["expires_at"],
                 created_by=created_by, target_kind=t.get("kind"),
                 target_digest=t.get("digest"), max_claims=b.get("max_claims"),
                 name=b.get("name"))


def _structure(g: Grant) -> tuple:
    return (g.grantee_id, g.grantee_type, g.resource_id, g.actions, g.effect, g.state,
            g.expires_at, g.target_kind, g.target_digest, g.max_claims, g.name)


def _confers(g: Optional[Grant]) -> frozenset:
    """What a grant authorizes: its actions if it is a live allow, else nothing."""
    if g is None or g.state != _ACTIVE or g.effect != "allow":
        return frozenset()
    return g.actions


def parse_time(value: Optional[str]) -> Optional[datetime]:
    """An ISO-8601 time as an aware datetime (a naive one is UTC), or None; `ValueError` for one
    that does not parse. Every expiry is compared as a time, never as text."""
    if value is None:
        return None
    t = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _later(a: Optional[str], b: Optional[str]) -> bool:
    """Is expiry `a` later than `b` (None is never)?"""
    if a == b:
        return False
    if a is None:
        return True
    if b is None:
        return False
    return parse_time(a) > parse_time(b)


def _widens(prior: Optional[Grant], new: Grant) -> bool:
    """Does `new` authorize anything `prior` did not, or for longer? A deny or a non-live grant
    authorizes nothing; dropping a deny widens."""
    if prior is not None and prior.effect == "deny" and prior.state == _ACTIVE and (
            new.effect != "deny" or new.state != _ACTIVE or not prior.actions <= new.actions):
        return True
    if prior is not None and prior.effect == "deny" and prior.state == _ACTIVE and (
            _later(prior.expires_at, new.expires_at)):
        return True                          # a deny that ends sooner lifts it sooner
    added = _confers(new) - _confers(prior)
    if added:
        return True
    return bool(_confers(new)) and prior is not None and _later(new.expires_at, prior.expires_at)


def _seen(rc: Reach, node: str) -> bool:
    return rc.r.node(node) is not None


def _same_mask(a, b) -> bool:

    return Mask.from_propagate(a).actions == Mask.from_propagate(b).actions


def _creation_grant(rc: Reach, ctx: "Context", new: Grant) -> Optional[str]:
    """The creator's own grant on what they created in this batch: on a self-rooted id (its
    root), any actions; on a member (its creation edge, already checked for create or add on the
    collection), no more than the creator's own walk reaches on it, plus update: whoever creates
    an artifact may change it (BUG-118). Read is never added, so a create-only member still opens
    nothing of the collection's."""
    if new.grantee_id != ctx.actor or new.grantee_type != "user" or new.effect != "allow":
        return None
    # The creation grant is the first live grant, and only that. A grant left revoked on an id
    # the operator retired (`retire_root`) belongs to its earlier life.
    if any(g.id != new.id and g.state == _ACTIVE for g in rc.r.grants_on(new.resource_id)):
        return None
    how = _created_in_batch(ctx, new.resource_id)
    if how == "root":
        return "the creation grant on a root created in this batch"
    if how == "edge" and new.actions <= _reached_actions(rc, ctx.actor, new.resource_id) | {"update"}:
        return "the creation grant on a member created in this batch, within its reach"
    return None


def _reached_actions(rc: Reach, actor: str, node: str) -> frozenset:
    """Every action `actor`'s own grants reach on `node`, on it or up its origin chain (the
    light-cone walk; an invite is no one's grant until claimed)."""
    return frozenset(a for a in ACTIONS if rc.reaches(actor, node, a))


#: The proof an invite's target gives in their own Origin session when they accept it in the app
#: (FR-004): `{"invite_id": <id>, "session": SESSION_TARGETED}`, with no claim token.
SESSION_TARGETED = "targeted"


def is_invite_target(rc: Reach, actor: str, inv: Grant) -> bool:
    """Does the invite name `actor`: their id, or their verified address (or its domain)?
    Raises when an email or domain invite meets an unverified address."""
    if inv.target_kind == "user_id":
        return target_digest("user_id", actor) == inv.target_digest
    email, verified = rc.r.identity(actor) or ("", False)
    if not verified or "@" not in email:
        raise EntryRefused("an email or domain invite needs the claimant's verified address")
    value = email if inv.target_kind == "email" else email.split("@", 1)[1]
    return target_digest(inv.target_kind, value) == inv.target_digest


def _target_or_none(rc: Reach, actor: str, inv: Grant) -> bool:
    """`is_invite_target`, False where an unverified address cannot be matched."""
    try:
        return is_invite_target(rc, actor, inv)
    except EntryRefused:
        return False


def _claim(rc: Reach, ctx: Context, new: Grant) -> Optional[str]:
    """The invite-claim rule, or None when this is not a claim it accepts.

    Two proofs are taken. The mailed claim token (`{"invite_id", "token"}`) proves the mailbox.
    In the app (FR-004), the invite's target accepts it in their own Origin session
    (`{"invite_id", "session": "targeted"}`): their id, or their verified address, already proves
    what the token would, so no token is needed. That proof takes an invite to an id or an exact
    address only. A domain invite names everyone at the domain, so it still needs its mailed
    token: without it, anyone at the domain could claim an invite that was never sent to them."""
    proof = ctx.proof or {}
    invite_id, token = proof.get("invite_id"), proof.get("token")
    in_session = proof.get("session") == SESSION_TARGETED
    if not isinstance(invite_id, str) or not (in_session or (isinstance(token, str) and token)):
        return None
    inv = rc.r.grant(invite_id)
    if (inv is None or inv.grantee_type != "invite" or inv.resource_id != new.resource_id
            or inv.state != _ACTIVE or inv.effect != "allow" or not unexpired(inv.expires_at)):
        raise EntryRefused("the invite is not a live invite on this resource")
    if in_session:
        if ctx.kind != ORIGIN_SESSION:
            raise EntryRefused("an invite is accepted without its token only in the person's "
                               "own Origin session")
        if inv.target_kind not in ("user_id", "email"):
            raise EntryRefused("an invite to a domain, or to no one, is claimed with its "
                               "mailed token")
    elif hashlib.sha256(token.encode()).hexdigest() != inv.grantee_id:
        raise EntryRefused("the claim token does not match the invite")
    if inv.target_kind and not is_invite_target(rc, ctx.actor, inv):
        raise EntryRefused("the claimant is not the invite's target")
    if inv.max_claims is not None and rc.r.claims_of(inv.id) >= inv.max_claims:
        raise EntryRefused("the invite has reached its claim limit")
    if not new.actions <= inv.actions or new.expires_at != inv.expires_at:
        raise EntryRefused("a claim takes no more than the invite's actions and keeps its expiry")
    ctx.claimed_from = inv.id
    return "an invite claim, proven"


def _retires_unchanged(prior: Optional[Grant], new: Grant) -> bool:
    """A grant taken from active to retired or deleted, and nothing else about it changed."""
    return (prior is not None and new.state != _ACTIVE and prior.state == _ACTIVE
            and _structure(prior)[:5] == _structure(new)[:5])


#: The actor kind of a grant key Origin minted, presented by Mantle for the agent acting on it
#: and checked at Origin against the key's entry: the key's id is the actor, and its members are
#: what it reaches.
GRANT_KEY = "grant_key"

#: Credentials Mantle holds or could hold: a person's access token, a delegation made for them
#: (review 12) and a grant key. On these Origin takes no change to authority.
MANTLE_HELD = ("access", "delegation", GRANT_KEY)


#: The actor kind of an entry the person makes in their own Origin session
#: (`POST /auth/me/authority/entries`), called by the web app directly (review 12).
ORIGIN_SESSION = "origin_session"


SESSION_ONLY = ("is made in the person's Origin session (POST /auth/me/authority/entries), never "
                "on a token Mantle holds")


def _session_only(what: str) -> "EntryRefused":
    return EntryRefused(f"{what} {SESSION_ONLY}")


def _held_grant_allowed(rc: Reach, ctx: Context, prior: Optional[Grant], new: Grant) -> bool:
    """What a token Mantle holds may still do to a grant: the creator's own creation grant on
    what they created in this batch, and an allow grant retired on a resource already deleted at
    Origin (review 15), which is bookkeeping: the resource opens nothing for anyone. Neither gives
    anyone anything. A deny is never lifted on a token Mantle holds."""
    if prior is None and new.grantee_id == ctx.actor and _creation_grant(rc, ctx, new):
        return True
    return (_retires_unchanged(prior, new) and prior.effect != "deny"
            and rc.gone(new.resource_id))


def _request(rc: Reach, actor: str, prior: Optional[Grant], new: Grant) -> Optional[str]:
    """A grant or revoke request (`requested`) and its withdrawal (`refused`) confer nothing, so
    they are co-signed on any token: a request for anyone who reaches some action on the resource,
    and a withdrawal for the one who asked. Applying a request (`active`, or `applied` for a
    revoke) is a grant change like any other, decided by the rules after this one."""
    if prior is None and new.state == _REQUESTED:
        if rc.effective_actions(actor, new.resource_id):
            return "one who reaches the resource asks for a change to it"
        raise EntryRefused("a request is made by one who reaches some action on the resource")
    if (prior is not None and prior.state == _REQUESTED and new.state == _REFUSED
            and actor == prior.created_by
            and (prior.resource_id, prior.grantee_id, prior.grantee_type) == (
                new.resource_id, new.grantee_id, new.grantee_type)):
        return "the one who asked withdraws the request"
    return None


def _known_server(name: str) -> bool:
    return _platform().known_server(name)


def _grantee_exists(rc: Reach, new: Grant) -> bool:
    """A grant names someone Origin knows (n1b): a person, the platform system principal, a
    persona server, or the commons for Read. An invite names a claim token's hash and is
    exempt; so is a deny on a principal no longer here."""
    if new.grantee_type != "user" or not _platform().checks_grantees():
        return True
    gid = str(new.grantee_id)
    if rc.r.is_person(gid):
        return True
    if gid == (_platform().system_principal_id() or ""):
        return True
    if gid.startswith("agience-server-") and _known_server(gid[len("agience-server-"):]):
        return True
    if gid == "public" and new.actions <= frozenset({"read"}):
        return True
    return False


#: A grant held by an artifact (FR-007): the artifact (`grantee_id`) holds the grant's actions on
#: the resource (`resource_id`). It opens nothing in a person's reach. Origin reads it when a
#: parent exchanges for a child's token: the parent must hold Invoke on the child
#: (`held_artifact_grant`), and the child's token reaches what the child holds (`held_reach`).
ARTIFACT_GRANTEE = "artifact"


#: What an artifact may hold on another: never delete, evict, share or admin.
ARTIFACT_ACTIONS = AGENT_WINDOW_ACTIONS


def _decide_artifact_grant(rc: Reach, ctx: Context, prior: Optional[Grant],
                           new: Grant) -> Optional[str]:
    """An artifact's grant on another artifact (the child, here): made in the person's Origin
    session, or on their proof for this one entry (`person_proved`), allow only, of actions in
    `ARTIFACT_ACTIONS`, by one who reaches each of them on the child and Update on the parent. It
    is retired by whoever made it, by Admin on the child, or by Update on the parent."""
    actor, child, parent = ctx.actor, new.resource_id, str(new.grantee_id)
    if ctx.kind not in (ORIGIN_SESSION, ORIGIN_PAGE) and not ctx.person_proved:
        raise _session_only("an artifact's grant")
    if not new.actions or not new.actions <= ARTIFACT_ACTIONS or new.effect != "allow":
        raise EntryRefused("an artifact holds create, read, update, invoke or add on another, "
                           "allow only", 400)
    if parent == child:
        raise EntryRefused("an artifact holds no grant on itself", 400)
    if prior is not None and new.state != _ACTIVE:
        if actor == prior.created_by:
            return "the grant's maker retires it"
        if rc.gone(child) or rc.gone(parent):
            return "retired on an artifact deleted at Origin"
        if rc.has_any_action(actor, child, "admin") or rc.reaches(actor, parent, "update"):
            return "admin on the child, or update on the parent, retires it"
        raise EntryRefused("an artifact's grant is retired by its maker, admin on the child, "
                           "or update on the parent")
    if not _seen(rc, parent) or rc.gone(parent):
        raise EntryRefused("the parent artifact is unknown to Origin's replica", 409)
    for action in sorted(new.actions):
        if not rc.reaches(actor, child, action):
            raise EntryRefused(f"the actor holds no {action} on the child")
    if not rc.reaches(actor, parent, "update"):
        raise EntryRefused("the actor holds no update on the parent")
    return "the actions on the child and update on the parent"


def _decide_grant(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    actor = ctx.actor
    new = _grant_from_body(b)
    prior = rc.r.grant(new.id)
    if new.grantee_type == "grant" and not ctx.bootstrap:
        # A key's member: made with the key, on Origin's own page, by the person who minted it,
        # on an active key. Who may grant it on the resource is decided below, as for any grant.
        key = getattr(rc.r, "key", lambda _k: None)(str(new.grantee_id))
        if ctx.kind != ORIGIN_PAGE:
            raise EntryRefused("a key and what it carries are made at Origin's own page "
                               "(POST /auth/me/keys)")
        if key is None or key["created_by"] != actor:
            raise EntryRefused("a key's members are added by the person who minted it")
        if key["state"] != _ACTIVE and new.state == _ACTIVE and (
                prior is None or prior.state != _ACTIVE):
            raise EntryRefused("a revoked key carries nothing new", 409)
    if not ctx.bootstrap and _seen(rc, new.resource_id) and rc.gone(new.resource_id):
        # Deleted at Origin (review 15): nothing is granted on it again. A grant on it may be
        # retired as bookkeeping, except a deny on a token Mantle holds: that is answered as
        # unchanged and stays, holding nothing open since the resource opens for no one.
        if not _retires_unchanged(prior, new):
            raise EntryRefused("the resource was deleted at Origin; nothing is granted on it", 409)
        if prior.effect == "deny" and ctx.kind in MANTLE_HELD:
            return None
    if not ctx.bootstrap and ctx.kind != "background":
        asked = _request(rc, actor, prior, new)
        if asked:
            return asked
    # A withdrawal undoes Mantle's own failed write, bound to that entry's actor, credential and
    # window and decided again against what the actor holds now; an entry made in the session is
    # confirmed when appended and is never withdrawn.
    if ctx.kind in MANTLE_HELD and not ctx.bootstrap and ctx.compensates is None and not (
            ctx.person_proved) and not (prior is not None and _structure(prior) == _structure(new)):
        if not _seen(rc, new.resource_id) or not _held_grant_allowed(rc, ctx, prior, new):
            what = "an invite" if new.grantee_type == "invite" else (
                "a deny" if new.effect == "deny" or (prior and prior.effect == "deny")
                else "a grant")
            raise _session_only(what)
    if (prior is None and not ctx.bootstrap and new.state == _ACTIVE
            and not _grantee_exists(rc, new)):
        raise EntryRefused(f"the grantee {new.grantee_id!r} does not exist")
    if prior is not None:
        if (prior.resource_id, prior.grantee_id, prior.grantee_type) != (
                new.resource_id, new.grantee_id, new.grantee_type):
            raise EntryRefused("a grant's resource and grantee do not change", 409)
        if (prior.target_kind, prior.target_digest, prior.max_claims) != (
                new.target_kind, new.target_digest, new.max_claims):
            raise EntryRefused("an invite's target and claim limit do not change", 409)
        if prior.name != new.name:
            raise EntryRefused("a key member's name does not change", 409)
        if _structure(prior) == _structure(new):
            return None
    resource = new.resource_id
    if not _seen(rc, resource):
        if ctx.bootstrap:
            return "bootstrap"
        raise EntryRefused("the resource is unknown to Origin's replica; it comes into being "
                           "only by its own root or creation edge")
    if ctx.bootstrap:
        return "bootstrap"
    if new.grantee_type == ARTIFACT_GRANTEE:
        return _decide_artifact_grant(rc, ctx, prior, new)
    widening = _widens(prior, new)
    # A deny is changed only by Admin on the resource, whoever issued it (architecture §51:
    # created_by grants nothing), and never on a token Mantle holds (review 15); a background
    # delegation changes none. One on a resource deleted at Origin is retired in the session.
    if prior is not None and (prior.effect == "deny" or new.effect == "deny"):
        if ctx.kind == ORIGIN_SESSION and _retires_unchanged(prior, new) and rc.gone(resource):
            return "a deny retired on a resource deleted at Origin"
        if ctx.kind != "background" and rc.has_any_action(actor, resource, "admin"):
            return "admin on the resource changes a deny"
        raise EntryRefused("a deny is changed only by Admin on the resource")
    if ctx.kind == "background":
        # The system principal's revocations (a peer's, an erasure's) must land under
        # enforcement. A narrowing never widens reach, so it is safe for confidentiality.
        if widening or (prior is None and new.effect == "deny"):
            raise EntryRefused("a background delegation does not issue or widen a grant")
        return "a narrowing by the system principal"

    if not widening:
        if prior is not None and new.state != _ACTIVE and prior.state == _ACTIVE:
            if actor == prior.grantee_id:
                return "the grantee gives up their own grant"
            if rc.gone(resource):
                return "retired on a resource deleted at Origin"
            if prior.grantee_type == "invite":
                if rc.has_any_action(actor, resource, "share", "admin"):
                    return "share or admin on the resource closes an invite"
                if prior.max_claims is not None and rc.r.claims_of(prior.id) >= prior.max_claims:
                    return "records that the invite is spent, as Origin counted"
                # FR-004: the person an invite names declines it, in their own Origin session.
                if (ctx.kind == ORIGIN_SESSION and prior.target_kind in ("user_id", "email")
                        and new.state == "retired" and _target_or_none(rc, actor, prior)):
                    return "the invite's target declines it"
                raise EntryRefused("an invite is closed by share or admin on the resource")
    created = _creation_grant(rc, ctx, new)
    if created:
        return created
    # `grants_router`: an invite needs share or admin; a direct grant, or any change to one,
    # needs admin.
    needs = ("share", "admin") if new.grantee_type == "invite" else ("admin",)
    if new.effect == "deny" and (prior is None or prior.effect != "deny"):
        needs = ("admin",)                   # a deny is an admin's, whoever issued the grant
    named = " or ".join(needs)
    refusal = EntryRefused(f"the actor holds no {named} on the resource")
    if rc.has_any_action(actor, resource, *needs):
        # The clamp bounds what a grant hands out (`clamp_grant_to_issuer`), so it applies to a
        # change that widens; a narrowing (a revocation) carries what it already carried.
        wider = sorted(new.actions - rc.effective_actions(actor, resource))
        if not (widening and new.effect == "allow" and wider):
            return f"{named} on the resource"
        refusal = EntryRefused(f"the grant carries {wider}, which the actor does not hold on "
                               f"the resource")
    # A claim is open to anyone the invite names, whatever else they hold.
    if (prior is None and new.grantee_type == "user" and new.grantee_id == actor
            and new.state == _ACTIVE and new.effect == "allow"):
        why = _claim(rc, ctx, new)
        if why:
            return why
    raise refusal


def _wider_mask(prior: Optional[list], new: Optional[list]) -> bool:
    p = Mask.from_propagate(prior).actions
    n = Mask.from_propagate(new).actions
    return not n <= p


def _decide_edge_add(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    actor = ctx.actor
    src, dst = b["src"], b["dst"]
    prior = rc.r.edge(src, dst)
    want = {"origin": b["origin"], "propagate": b["propagate"]}
    if prior is not None and bool(prior["origin"]) == bool(want["origin"]) and _same_mask(
            prior["propagate"], want["propagate"]):
        return None                  # a restatement: compared as masks, not encodings
    if not ctx.bootstrap and any(_seen(rc, n) and rc.gone(n) for n in (src, dst)):
        raise EntryRefused("a node deleted at Origin takes no edge, in or out", 409)
    if prior is not None and prior["origin"] and not want["origin"]:
        # A demotion would delete the member at Origin without charging its root (review 30,
        # F1): a creation edge is removed, never demoted, by bootstrap too.
        raise EntryRefused("a creation edge is removed, never demoted", 403)
    if ctx.bootstrap and b["origin"] and _seen(rc, dst) and rc.gone(dst):
        raise EntryRefused("a node deleted at Origin takes no creation edge, by bootstrap "
                           "either", 409)
    if prior is not None and ctx.kind in MANTLE_HELD and not ctx.bootstrap:
        raise _session_only("a change to what an edge conducts")
    if b["origin"]:
        parent = rc.origin_parent(dst)
        if parent is not None and parent[0] != src:
            raise EntryRefused("the member already has its creation edge; a move is secondary "
                               "containment", 409)
    if ctx.bootstrap:
        if b["origin"] and prior is None and rc.r.is_person(dst):
            raise EntryRefused("a creation edge cannot claim a person's id, by bootstrap either")
        return "bootstrap"
    if ctx.kind == "background":
        if (prior is not None and not (want["origin"] and not prior["origin"])
                and not _wider_mask(prior["propagate"], want["propagate"])):
            return "a narrowing by the system principal"
        raise EntryRefused("a background delegation does not add or widen an edge")
    if not _seen(rc, src):
        raise EntryRefused("the collection is unknown to Origin's replica")
    may_add = rc.reaches(actor, src, "create") or rc.reaches(actor, src, "add")
    if prior is None:
        if b["origin"]:
            if _seen(rc, dst):
                raise EntryRefused("an existing id has its creation once; a creation edge "
                                   "cannot claim it")
            if rc.r.is_person(dst):
                raise EntryRefused("a creation edge cannot claim a person's id")
            if _derived_for_another(ctx, dst):
                raise EntryRefused("this id is derived from another person's id; only that "
                                   "person creates it")
        elif not _seen(rc, dst):
            raise EntryRefused("the member is unknown to Origin's replica")
        if may_add:
            return "create or add reaching the collection"
        raise EntryRefused("the actor reaches the collection for neither create nor add")
    if want["origin"] and not prior["origin"]:
        raise EntryRefused("secondary containment does not become a creation edge")
    # What an existing edge conducts decides who reaches everything below it: changing it,
    # wider or narrower, is Admin's on the collection (architecture §51: Add is intake, Evict
    # removes the edge; neither rewrites another member's mask).
    if rc.has_any_action(actor, src, "admin"):
        return "admin on the collection changes what the edge conducts"
    raise EntryRefused("changing what an edge conducts needs admin on the collection")


def _decide_edge_remove(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    actor = ctx.actor
    src, dst = b["src"], b["dst"]
    if rc.r.edge(src, dst) is None:
        return None
    if ctx.bootstrap:
        return "bootstrap"
    if ctx.kind == "background":
        return "a removal by the system principal"
    if rc.gone(src) or rc.gone(dst):
        return "what is left of a node deleted at Origin goes with it"
    if rc.r.edge(src, dst).get("origin"):
        # Removing a creation edge deletes the member at Origin (review 15), so it is Delete's,
        # or Admin's on the collection; Evict alone removes a secondary edge (architecture §51).
        if rc.reaches(actor, dst, "delete") or rc.has_any_action(actor, src, "admin"):
            return "delete reaching the member (or admin on the collection) deletes it"
        raise EntryRefused("removing a creation edge deletes the member: it needs delete "
                           "reaching the member, or admin on the collection; evict removes only a "
                           "secondary edge")
    if (rc.reaches(actor, src, "evict") or rc.has_any_action(actor, src, "admin")
            or rc.reaches(actor, dst, "delete")):
        return "evict (or admin) on the collection, or delete on the member"
    raise EntryRefused("the actor may neither evict from the collection nor delete the member")


_IDENTITY_NS = uuid.uuid5(uuid.NAMESPACE_DNS, "artifact-identity.mantle.agience.ai")


def memory_collection_id(person: str) -> str:
    """The person's Ember memory collection: Mantle's identity id for (person, `ember:memory`)
    (`services.artifact_identity`)."""
    return str(uuid.uuid5(_IDENTITY_NS, f"{person}\nember:memory"))


def _derived_for_another(ctx: "Context", node_id: str) -> Optional[str]:
    owner = _history(ctx).derived_owner(node_id)
    return owner if owner is not None and owner != ctx.actor else None


def _decide_root(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    actor = ctx.actor
    principal, root = b["principal_id"], b["root_id"]
    prior = rc.r.root_entry(principal)
    if prior is not None:
        if prior["root_id"] == root:
            return None
        raise EntryRefused("this key principal is registered under another root", 409)
    if rc.r.node(principal) is not None and rc.gone(principal):
        # Deleted at Origin (review 16): registering it as a root would not bring it back, and
        # it is no one's to register.
        raise EntryRefused("this node was deleted at Origin; it is not registered as a root", 409)
    walked = rc.root_of(principal)
    if walked != root:
        raise EntryRefused(f"Origin's replica walks {principal!r} to another root", 409)
    if ctx.bootstrap:
        if rc.r.is_person(principal) and root != principal:
            raise EntryRefused("a person's key roots to that person, by bootstrap either")
        return "bootstrap"
    if rc.r.is_person(principal) and actor != principal:
        raise EntryRefused("a person's own key is registered only by that person")
    if _derived_for_another(ctx, principal):
        raise EntryRefused("this id is derived from another person's id; only that person "
                           "registers it")
    node = rc.r.node(principal)
    if node is None:
        # The creation the store recorded for this id: made by this actor, just now.
        made = (ctx.proof or {}) if isinstance(ctx.proof, dict) else {}
        if not rc.r.is_person(principal):
            try:
                when = parse_time(made.get("created_at"))
            except (ValueError, TypeError):
                when = None
            now = datetime.now(timezone.utc)
            if (made.get("created_by") != actor or when is None
                    or not now - timedelta(minutes=ROOT_FRESHNESS_MINUTES) <= when
                    <= now + timedelta(minutes=1)):
                raise EntryRefused("a new key principal is registered with its creation: by its "
                                   "creator, freshly minted")
        return "a new key principal, by its creator"
    if rc.has_any_action(actor, principal, "admin") or _created_in_batch(ctx, principal):
        return "admin on it, or its creation in this batch, registers its root"
    raise EntryRefused("this id was brought into being by someone else")


def _decide_retired_drop_key(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    """A drop key is not part of the authority model: writing without reading
    is a grant with Add and nothing else, and sealing what is added to the collection's readers is
    Mantle's key material, which Origin never stores or co-signs."""
    raise EntryRefused("a drop key is not an authority entry: write-without-read is a grant with "
                       "Add and nothing else", 400)


def _decide_root_retire(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    raise EntryRefused("a root or node is retired only by the operator, through the console")


def _job_scope(rc: Reach, actor: str, principal: str, collections: list) -> bool:
    """May `actor` grant (or revoke) a job over `principal` and `collections`? The person whose
    key it is, for their own master key; Admin on a collection, for that collection's key and for
    each collection listed. Never by `created_by` (architecture §51)."""
    from prism.trust.reach import collection_key_collection

    own = collection_key_collection(principal)
    if own is not None:
        needs = {own, *collections}
    elif principal == actor and rc.r.is_person(actor):
        needs = set(collections)
    elif _a_root(rc, principal):
        # A root's own master key, which keys its legacy content: granted over by a full
        # reader-Admin of the root only (review 28, L1), the same rule that releases the key, so a
        # job never opens a key wider than its grantor's Read.
        return (rc.full_reader_admin(actor, principal)[0]
                and all(_admin_and_read(rc, actor, c) for c in collections))
    else:
        return False
    return all(_admin_and_read(rc, actor, c) for c in needs)


def _admin_and_read(rc: Reach, who: str, collection: str) -> bool:
    """Admin on `collection`, and Read on it (review 10, R4): a job opens the collection's key,
    and a key is a Read."""
    return (_seen(rc, collection) and rc.has_any_action(who, collection, "admin")
            and rc.reaches(who, collection, "read"))


#: The actor kind of an entry Origin appends for a person at its own page, in their Origin session
#: with a fresh step-up (`/auth/me/job-grants`): the only way a job grant is made (review 9, H2).
ORIGIN_PAGE = "origin_page"


def _decide_job_grant(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    """A job grant: made by the person whose key it is or an Admin of each collection, on their
    own credential (never a background, seed or bootstrap one), live at most
    `JOB_GRANT_MAX_DAYS`; only revoked after, by the same rights or the operator."""
    why_not = _platform().custody_refusal()
    if why_not:
        raise EntryRefused(why_not)
    if ctx.kind in MANTLE_HELD:
        raise EntryRefused("a job grant is made and revoked at Origin's own page, in the "
                           "person's Origin session (POST /auth/me/job-grants), never on a token "
                           "Mantle holds")
    if ctx.kind == ORIGIN_SESSION and b["kind"] == "job_grant":
        raise EntryRefused("a job grant is made on Origin's own page at POST /auth/me/job-grants")
    if ctx.bootstrap or ctx.kind not in (ORIGIN_PAGE,):
        raise EntryRefused("a job grant is made on a person's own credential")
    prior = getattr(rc.r, "job_grant", lambda _g: None)(b["grant_id"])
    if prior is None and ctx.kind != ORIGIN_PAGE:
        # Mantle holds every person's access token, and a delegation is Mantle's too: neither
        # alone may hand a background job weeks of the person's key.
        raise EntryRefused("a job grant is made at Origin's own page, in the person's Origin "
                           "session (POST /auth/me/job-grants)")
    if prior is not None:
        same = {k: prior[k] for k in ("job", "principal", "collections", "expires_at")}
        if (same != {k: b[k] for k in same}
                or sorted(prior.get("reach") or []) != list(b.get("reach") or [])
                or sorted(prior.get("actions") or []) != list(b.get("actions") or [])):
            raise EntryRefused("a job grant does not change; grant a new one", 409)
        if prior["state"] == b["state"]:
            return None
        if b["state"] != "revoked":
            raise EntryRefused("a revoked job grant stays revoked", 409)
        if not _job_scope(rc, ctx.actor, b["principal"], b["collections"]):
            raise EntryRefused("a job grant is revoked by the person whose key it is or an Admin "
                               "of its collections")
        return "the job grant is revoked"
    if b["state"] != _ACTIVE:
        raise EntryRefused("a new job grant is active", 400)
    until = parse_time(b["expires_at"])
    now = datetime.now(timezone.utc)
    if until <= now or until > now + timedelta(days=JOB_GRANT_MAX_DAYS):
        raise EntryRefused(f"a job grant ends in the future, within {JOB_GRANT_MAX_DAYS} days",
                           400)
    if not _job_scope(rc, ctx.actor, b["principal"], b["collections"]):
        raise EntryRefused("a job grant is made by the person whose key it is, or an Admin of "
                           "each collection it names")
    window = is_agent_window_job(b["job"])
    timer = is_reach_job(b["job"]) or window
    if window != bool(b.get("actions")):
        raise EntryRefused("an agent window's job grant names its actions, and only one does", 400)
    if window and not set(b["actions"]) <= AGENT_WINDOW_ACTIONS:
        raise EntryRefused("an agent window's actions are drawn from "
                           + ", ".join(sorted(AGENT_WINDOW_ACTIONS)), 400)
    if window and until > now + timedelta(days=AGENT_WINDOW_MAX_DAYS):
        raise EntryRefused(f"an agent window's job grant ends within {AGENT_WINDOW_MAX_DAYS} days",
                           400)
    if b["job"].startswith(RUN_JOB_PREFIX) and until > now + timedelta(minutes=RUN_GRANT_MAX_MINUTES):
        raise EntryRefused(f"a run's job grant ends within {RUN_GRANT_MAX_MINUTES} minutes", 400)
    if timer != bool(b.get("reach")):
        raise EntryRefused("a timer's job grant names what it reaches (reach), and only a timer's "
                           "does", 400)
    if timer and (b["principal"] != ctx.actor or b["collections"]):
        raise EntryRefused("a timer's job grant is over the person's own key, and no collection",
                           400)
    return "a job grant within the actor's own authority"


def _decide_key(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    """A grant key: minted on Origin's own page in the person's session (never on a token Mantle
    holds, nor by a key), ending within `KEY_MAX_DAYS`; it does not change after, and is revoked
    by the person who minted it (the operator revokes any, `_decide_operator`)."""
    if ctx.kind != ORIGIN_PAGE or ctx.bootstrap:
        raise EntryRefused("a key is made and revoked at Origin's own page, in the person's "
                           "Origin session (POST /auth/me/keys)")
    prior = getattr(rc.r, "key", lambda _k: None)(b["grant_id"])
    if prior is not None:
        same = {k: prior.get(k) for k in ("token_hash", "hint", "name", "expires_at", "agent")}
        if same != {k: b.get(k) for k in same}:
            raise EntryRefused("a key does not change; mint a new one", 409)
        if prior["state"] == b["state"]:
            return None
        if b["state"] != "revoked":
            raise EntryRefused("a revoked key stays revoked", 409)
        if prior["created_by"] != ctx.actor:
            raise EntryRefused("a key is revoked by the person who minted it")
        return "the key is revoked"
    if b["state"] != _ACTIVE:
        raise EntryRefused("a new key is active", 400)
    if getattr(rc.r, "key_by_hash", lambda _h: None)(b["token_hash"]) is not None:
        raise EntryRefused("that token is already a key", 409)
    until = parse_time(b["expires_at"])
    now = datetime.now(timezone.utc)
    if until <= now or until > now + timedelta(days=KEY_MAX_DAYS):
        raise EntryRefused(f"a key ends in the future, within {KEY_MAX_DAYS} days", 400)
    return "a key the person mints for themselves"


#: The actor kind of a link Origin appends when a person proves their existing account by a step-up
#: at a first provider sign-in (`link_claim_router`): the only way a link entry is made.
LINK_CLAIM = "link_claim"


#: The step-ups that prove an account for a link.
LINK_STEP_UPS = frozenset({"passkey", "code"})


def _decide_link(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    """A link is made only by Origin, for the person it names, after that person's step-up on
    the account (a passkey of it, or a code mailed to its address). A provider identity joins one
    person: a link naming another person while it is linked is refused."""
    if ctx.kind != LINK_CLAIM:
        raise EntryRefused("a link is made by Origin when the person proves the account by a "
                           "step-up at their first provider sign-in, never on a credential")
    if ctx.actor != b["principal_id"]:
        raise EntryRefused("a link names the person who proved the account")
    if b["state"] == "linked" and (ctx.proof or {}).get("step_up") not in LINK_STEP_UPS:
        raise EntryRefused("a link needs the person's step-up on the account (a passkey or a "
                           "mailed code)")
    prior = _history(ctx).last_link(b["provider"], b["subject"])
    if prior is not None:
        pb = json.loads(prior.body)
        if pb["state"] == "linked" and pb["principal_id"] != b["principal_id"]:
            raise EntryRefused("this provider identity is linked to another person", 409)
        if pb["state"] == b["state"] and pb["principal_id"] == b["principal_id"]:
            return None
    elif b["state"] == "unlinked":
        return None
    return f"a person {b['state']} a provider identity after a step-up"


_DECIDE = {"grant": _decide_grant, "edge.add": _decide_edge_add,
           "edge.remove": _decide_edge_remove, "root": _decide_root,
           "root.confirm_empty": lambda rc, ctx, b: _operator_only(),
           "drop_key": _decide_retired_drop_key, "root.retire": _decide_root_retire,
           "job_grant": _decide_job_grant, "key": _decide_key, "link": _decide_link}


#: Actions a link never conducts, whatever its writer holds: passing them on is a grant decision,
#: made by a grant or an invite, never by placing an artifact somewhere.
LINK_WITHHOLDS = ("share", "admin")


def link_mask(held) -> List[str]:
    """What a link may conduct for a writer holding the actions *held* on what it links: those
    actions less `LINK_WITHHOLDS`, and nothing unless *held* includes Share, since only a Share
    holder may pass the artifact on at all. A link is never wider than its writer's authority,
    and never conducts Share or Admin. In `ACTIONS` order."""
    held = set(held or ())
    if "share" not in held:
        return []
    return [a for a in ACTIONS if a in held and a not in LINK_WITHHOLDS]


def _conducts_existing_link(rc: Reach, ctx: "Context", b: dict) -> bool:
    """The operator's second widening: an existing link (not a creation edge)
    stored with the empty mask is restated to conduct what a link its adder wrote now would
    (`link_mask` over the adder's actions on what it links), when that is anything. Nothing else
    about the edge changes."""
    if b["origin"] or not _has_history(ctx):
        return False
    prior = rc.r.edge(b["src"], b["dst"])
    if prior is None or prior["origin"] or not _same_mask(prior["propagate"], []):
        return False
    adder = _history(ctx).link_adder(b["src"], b["dst"])
    mask = link_mask(a for a in ACTIONS if adder and rc.reaches(adder, b["dst"], a))
    return bool(mask) and b["propagate"] is not None and _same_mask(b["propagate"], mask)


#: The one job the operator grants over a principal other than the platform system principal: the
#: split of a non-person principal's whole master key (review 26, H1). No person ever acts as the
#: platform user, the system principal or a persona's principal on their own credential, so no
#: call splits their keys; the split pass does, under this grant.
NON_PERSON_CUSTODY_JOB = "platform.custody"


def platform_principals() -> frozenset:
    """The platform's own key principals, which no one acts as on their own credential: the
    platform user, the platform system principal, and each persona's server principal
    (`agience-server-<persona>`)."""
    from prism.trust.service_identity import SERVER_DELEGATION_SIGNERS
    from prism.trust.use_verdict import SERVER_PREFIX

    # Every service that holds a server delegation of its own, Crystal included (review 30, I1).
    out = {SERVER_PREFIX + p for p in SERVER_DELEGATION_SIGNERS}
    for own in (_platform().platform_user_id(), _platform().system_principal_id()):
        if own:
            out.add(own)
    return frozenset(out)


def _a_root(rc: "Reach", principal: str) -> bool:
    """Is `principal` a root the replica knows (no creation parent), other than a person and the
    platform's own principals: a top-level collection or artifact."""
    return Reach(rc.r, platform=platform_principals()).is_root(principal)


def _decide_narrowed(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    """A person's narrowed delegation acts for them only in its scopes:
    `ember:memory` creates a member in the person's own memory collection (the creation edge and
    the member's creation grant, in the same batch). Ember never makes the memory collection (the
    person's own token does, at sign-in), never makes
    or changes any other grant (sharing is the person's own act, in their own session), and never
    opens a key. `mantle:home` (mantle-login's sign-in, enrolling the person's home node) registers
    the root of the person's own master key, as their own token would, and nothing else."""
    actor, kind = ctx.actor, b["kind"]
    if "mantle:home" in ctx.scopes and kind == "root" and b["principal_id"] == actor:
        return _decide_root(rc, ctx, b)
    mid = memory_collection_id(actor)
    memory = "ember:memory" in ctx.scopes
    if memory and kind == "edge.add" and b["src"] == mid and b["origin"] \
            and rc.r.edge(b["src"], b["dst"]) is None and not _seen(rc, b["dst"]) \
            and _seen(rc, mid):
        return _decide_edge_add(rc, ctx, b)
    if memory and kind == "grant":
        new = _grant_from_body(b)
        prior = rc.r.grant(new.id)
        parent = rc.origin_parent(new.resource_id)
        if prior is None and new.grantee_id == actor and new.grantee_type == "user" \
                and parent is not None and parent[0] == mid and new.resource_id != mid:
            why = _creation_grant(rc, ctx, new)
            if why:
                return why
    raise EntryRefused(f"a narrowed delegation does not make this {kind} change: it acts only "
                       f"for its scopes {list(ctx.scopes)}, and never makes the memory "
                       f"collection or a share")


def _decide_persona(rc: Reach, ctx: Context, b: dict) -> Optional[str]:
    """A persona acts for its person on the one path a persona's routes need (review 26, L5): it
    creates a member (a memory, a note) by its creation edge in a collection its person reaches for
    Create or Add (`_decide_edge_add`, as for the person), and gives its person the creation grant
    on that member in the same batch, no wider than the person's own reach plus update
    (`_creation_grant`).
    It also links an existing artifact into such a collection by a new link that conducts nothing
    (the empty mask), so the link widens no one's reach; `_decide_edge_add` decides it as for the
    person, who must reach the collection for Create or Add.
    It makes no root, no share, no deny, no edge removal and no change to what an edge conducts,
    and it never opens a key."""
    kind = b["kind"]
    if kind == "edge.add" and b["origin"] and rc.r.edge(b["src"], b["dst"]) is None             and not _seen(rc, b["dst"]):
        return _decide_edge_add(rc, ctx, b)
    if (kind == "edge.add" and not b["origin"] and b["propagate"] is not None
            and _same_mask(b["propagate"], []) and rc.r.edge(b["src"], b["dst"]) is None):
        return _decide_edge_add(rc, ctx, b)
    if kind == "grant":
        new = _grant_from_body(b)
        if rc.r.grant(new.id) is None:
            why = _creation_grant(rc, ctx, new)
            if why:
                return why
    raise EntryRefused(f"a persona's delegation does not make this {kind} change: it makes only "
                       f"a new member for its person, by its creation edge, a link that conducts "
                       f"nothing, and its person's creation grant on it")


def _operator_only():
    raise EntryRefused("no one confirms a root empty any more; a charged root's key is rotated "
                       "at step 21", 403)


def _decide_operator(rc: Reach, ctx: "Context", b: dict) -> Optional[str]:
    """The operator, through the console, revokes or removes. They widen reach in two cases only:
    restoring a creation edge a removal took from a held member, and conducting an existing link
    stored with the empty mask whose adder holds Share on what it links. They also retire a planted
    root or node (its grants revoked and its edges removed first, as their own entries)."""
    if b["kind"] == "root.confirm_empty":
        raise EntryRefused("a charged root is no longer confirmed: its key is rotated at step 21 "
                           "and opens for its own principal alone", 409)
    if b["kind"] == "root.retire":
        pid = b["principal_id"]
        if rc.r.root_entry(pid) is None and rc.r.node(pid) is None:
            return None
        if rc.r.has_edges(pid) or any(g.state == _ACTIVE and g.effect == "allow"
                                      for g in rc.r.grants_on(pid)):
            raise EntryRefused("revoke its grants and remove its edges first", 409)
        return "the operator retires a root"
    if b["kind"] == "job_grant":
        prior = rc.r.job_grant(b["grant_id"])
        if prior is not None:
            if prior["state"] == b["state"]:
                return None
            if b["state"] == "revoked":
                return "the operator revokes a job grant"
            raise EntryRefused("a revoked job grant stays revoked", 409)
        if is_reach_job(b["job"]) or is_agent_window_job(b["job"]) or b.get("reach"):
            raise EntryRefused("a timer's job grant is the person's own, made at Origin's page")
        system = _platform().system_principal_id()
        if (system and b["principal"] != system and b["job"] == NON_PERSON_CUSTODY_JOB
                and not b["collections"] and _has_history(ctx)):
            # The split of a non-person principal's key (review 26, H1): never a person's or a
            # collection's.
            _history(ctx).non_person_principal(b["principal"])
            return "the operator grants the split of a non-person principal's key"
        if not system or b["principal"] != system:
            raise EntryRefused("the operator grants jobs for the platform's own principal only; "
                               "a person or an Admin grants them over their own keys", 403)
        missing = [c for c in b["collections"] if not _admin_and_read(rc, system, c)]
        if missing:
            raise EntryRefused(f"the platform principal holds no Admin and Read on {missing}: the "
                               "operator's job grants cover only the platform's own collections",
                               403)
        return "the operator grants a job for the platform's own principal"
    if b["kind"] == "key":
        if b["state"] != "revoked":
            raise EntryRefused("the operator only revokes a key", 403)
        prior = getattr(rc.r, "key", lambda _k: None)(b["grant_id"])
        if prior is not None and prior["state"] == "revoked":
            return None
        # One minted before the ledger is unknown here and is revoked by id alone: a revocation
        # only narrows, and Mantle applies it to the key it holds under that id.
        return "the operator revokes a key"
    if b["kind"] == "edge.add":
        # Restoring the creation edge a removal took from a member still held elsewhere, which
        # Origin read as deleting it (2026-11-14); and conducting an existing link (2026-11-15).
        src, dst = b["src"], b["dst"]
        if (b["origin"] and rc.origin_parent(dst) is None and rc.r.has_edges(dst)
                and _has_history(ctx) and _history(ctx).last_creation_parent(dst) == src):
            return "the operator restores a creation edge a removal took from a held member"
        if _conducts_existing_link(rc, ctx, b):
            return "the operator conducts a link as far as its adder's link would"
        raise EntryRefused("the operator adds an edge only to restore the creation edge a removal "
                           "took from a member still held elsewhere, or to conduct a link stored "
                           "with the empty mask whose adder holds share on what it links", 403)
    if b["kind"] == "edge.remove":
        return None if rc.r.edge(b["src"], b["dst"]) is None else "the operator removes an edge"
    if b["kind"] == "grant":
        prior = rc.r.grant(b["grant_id"])
        new = _grant_from_body(b)
        if prior is None and new.state == _ACTIVE:
            why = _new_account_grant(rc, ctx.actor, b) or _definitions_grant(rc, ctx.actor, b)
            if why:
                return why
        if (prior is not None and ctx.retiring and prior.resource_id == ctx.retiring
                and prior.effect == "deny" and new.state != _ACTIVE
                and _structure_key(prior) == _structure_key(new)):
            return "a planted deny goes with the root the operator retires"
        if prior is None or _widens(prior, new) or _structure_key(prior) != _structure_key(new):
            raise EntryRefused("the operator only revokes a grant here", 403)
        return "the operator revokes a grant"
    raise EntryRefused("the operator only revokes grants and removes edges here", 403)


def new_accounts_receive_id(operator: str) -> str:
    """The operator's "New accounts receive" collection. Its edges are the list: every new account
    receives, on each member, what the edge into it conducts, within the ceiling
    (`new_account_ceiling_id`) and what the operator itself reaches. The id is derived from the
    operator's, so Mantle and Origin name the same collection without a setting."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"agience://new-accounts-receive/{operator}"))


def new_account_ceiling_id(operator: str) -> str:
    """The operator's "New account ceiling" collection. The edge from it into "New accounts
    receive" is the most a new account receives on any one member: its mask bounds every edge
    of the list. No such edge, or a ceiling someone other than the operator made, gives none."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"agience://new-account-ceiling/{operator}"))


def _new_account_ceiling(rc: Reach, operator: str, coll: str) -> frozenset:
    ceiling = new_account_ceiling_id(operator)
    if (rc.r.node(ceiling) or {}).get("created_by") != operator or rc.gone(ceiling):
        return frozenset()
    edge = rc.r.edge(ceiling, coll)
    if edge is None:
        return frozenset()
    return frozenset(Mask.from_propagate(edge.get("propagate")).actions)


def _new_account_actions(rc: Reach, operator: str, member: str, propagate,
                         ceiling: frozenset) -> frozenset:
    edge = frozenset(Mask.from_propagate(propagate).actions) & ceiling
    return frozenset(a for a in edge if rc.reaches(operator, member, a))


def _new_account_list(rc: Reach, operator: str) -> list:
    """`[(member, actions)]` in the operator's "New accounts receive" collection, or [] when
    there is no such collection or someone other than the operator made it."""
    coll = new_accounts_receive_id(operator)
    if (rc.r.node(coll) or {}).get("created_by") != operator or rc.gone(coll):
        return []
    ceiling = _new_account_ceiling(rc, operator, coll)
    out = []
    for member, propagate in rc.r.children(coll):
        acts = _new_account_actions(rc, operator, str(member), propagate, ceiling)
        if acts and not rc.gone(str(member)):
            out.append((str(member), acts))
    return out


def _new_account_grant(rc: Reach, operator: str, b: dict) -> Optional[str]:
    """Why the operator's grant `b` is one a new account receives, or None: a person, allow, no
    expiry, target or claim limit, on a member of the operator's "New accounts receive"
    collection, carrying no more than `_new_account_list` gives on it."""
    if b.get("grantee_type") != "user" or b.get("effect") != "allow":
        return None
    if not rc.r.is_person(str(b.get("grantee_id"))):
        return None
    if b.get("expires_at") or b.get("target") or b.get("max_claims") is not None:
        return None
    actions = frozenset(b.get("actions") or ())
    for member, acts in _new_account_list(rc, operator):
        if member == str(b.get("resource_id")) and actions and actions <= acts:
            return "a grant every new account receives (the operator's New accounts receive)"
    return None


#: What the operator definitions' publisher, the platform's system principal, is given on the
#: platform operators' collection: create, and nothing more. Create does not carry read, so it
#: reaches only what its own creation grants give it.
DEFINITIONS_ACTIONS = frozenset({"create"})


def platform_operators_id() -> Optional[str]:
    """The platform operators' collection: Mantle's seed id for `platform/platform-operators` under
    the instance namespace, or None without one."""
    ns = _platform().instance_namespace()
    return str(uuid.uuid5(ns, "platform/platform-operators")) if ns else None


def _definitions_target(rc: Reach, operator: str) -> Optional[tuple]:
    """(collection, system principal) when the operator made the platform operators' collection,
    still holds create on it, and the node has a system principal; else None."""
    system = _platform().system_principal_id() or ""
    coll = platform_operators_id()
    if not system or not coll or not operator or system == operator:
        return None
    if (rc.r.node(coll) or {}).get("created_by") != operator or rc.gone(coll):
        return None
    if not rc.reaches(operator, coll, "create"):
        return None
    return coll, system


def _definitions_grant(rc: Reach, operator: str, b: dict) -> Optional[str]:
    """Why the operator's grant `b` is the definitions publisher's, or None: the system principal,
    allow, create alone, no expiry, target or claim limit, on the platform operators' collection
    the operator made."""
    target = _definitions_target(rc, operator)
    if target is None:
        return None
    coll, system = target
    if (b.get("grantee_type") != "user" or str(b.get("grantee_id")) != system
            or str(b.get("resource_id")) != coll or b.get("effect") != "allow"):
        return None
    if b.get("expires_at") or b.get("target") or b.get("max_claims") is not None:
        return None
    if frozenset(b.get("actions") or ()) != DEFINITIONS_ACTIONS:
        return None
    return "the operator gives the platform's principal create on the platform operators' collection"


def _structure_key(g) -> tuple:
    return (g.resource_id, g.grantee_id, g.grantee_type)
