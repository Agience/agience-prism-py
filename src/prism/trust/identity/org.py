"""An organization's OIDC provider: an org URL whose authorization servers issue its tokens, and whose
management API keeps an agent directory. One config block names it:

    {"provider": "org", "org": "https://<org host>", "authorization_server": "default",
     "audience": "<client id or api://...>", "namespace": "<tenant key>",
     "directory_scope": "<the scope that manages agents>"}

The issuer is the org's authorization server (`<org>/oauth2/<id>`), or the org itself when
`authorization_server` is "org" (the org's own server, which issues tokens for the org's management
APIs only, so a resource like Agience normally uses one of its own). An explicit `issuer` wins.
Groups come from the `groups` claim, which the authorization server must be set to issue. A token
whose subject is its own client (`sub == cid`, the client credentials flow an agent or service
uses) names an agent. A person's subject is the stable user id (`uid`, which an access token
carries beside its `sub`, the sign-in name, and which is an ID token's `sub`), so an access token
and a sign-in name the same person. It uses only the open standards every provider speaks.

The org's agents directory is the adapter's `AgentDirectory`: `directory(http, token=...)` returns
an `OrgAgentDirectory` over the org's management API, authenticated by the bearer token `token`
returns (an org authorization server token the caller obtains by client credentials with
private_key_jwt, for the block's `directory_scope`). A block with no `directory_scope` names no
directory grant. Each agent carries its Agience artifact id as an external id and its person as
its owner.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import quote

from . import (AgentRecord, Capability, DirectoryError, IdentityProvider, ProviderError, TokenSource,
               Transport, register)
from .oidc import _common

ORG_CAPABILITIES = (Capability.DISCOVERY | Capability.GROUPS | Capability.SCIM
                    | Capability.TOKEN_EXCHANGE | Capability.ID_JAG | Capability.PRIVATE_KEY_JWT
                    | Capability.DPOP | Capability.CIBA | Capability.ACR_STEP_UP
                    | Capability.BACKCHANNEL_LOGOUT | Capability.SHARED_SIGNALS
                    | Capability.AGENT_DIRECTORY)


def org_issuer(cfg: Mapping[str, Any]) -> str:
    if cfg.get("issuer"):
        return str(cfg["issuer"]).rstrip("/")
    org = str(cfg.get("org") or "").rstrip("/")
    if not org.startswith("https://"):
        raise ProviderError("an org block needs its org as an https URL, or an issuer")
    server = str(cfg.get("authorization_server") or "default")
    return org if server == "org" else f"{org}/oauth2/{server}"


def org_url(cfg: Mapping[str, Any], issuer: str) -> str:
    """The org URL: the block's `org`, else the issuer without its `/oauth2/<id>`."""
    org = str(cfg.get("org") or "").rstrip("/")
    return org or issuer.split("/oauth2/", 1)[0].rstrip("/")


class OrgAgentDirectory:
    """The org's agents directory over an injected transport: one agent per Agience agent,
    found by its external id (the record's ref), so putting the same ref twice updates one agent.
    Every non-2xx answer raises `DirectoryError`, except 404 on a removal."""

    # ── API shape: every path, method and field name this class sends is here (B-4616) ──────────
    AGENTS_PATH = "/workload-principals/api/v1/ai-agents"       # list and create
    AGENT_PATH = AGENTS_PATH + "/{id}"                           # read, update, delete
    KEYS_PATH = AGENT_PATH + "/credentials/jwks"                 # add a key
    KEY_PATH = KEYS_PATH + "/{kid}"                              # remove a key
    UPDATE_METHOD = "PUT"
    FIND_FILTER = 'profile.externalId eq "{ref}"'                # look an agent up by its ref
    LIST_KEY = "items"           # where a list answer keeps its agents, when it is not a bare list
    ID_FIELD = "id"
    PROFILE_FIELD = "profile"
    NAME_FIELD = "name"
    DESCRIPTION_FIELD = "description"
    EXTERNAL_ID_FIELD = "externalId"
    KIND_FIELD = "agentType"
    OWNERS_FIELD = "owners"
    OWNER_TYPE = "USER"
    TOKEN_PATH = "/oauth2/v1/token"      # the org's token endpoint for its management APIs
    # ───────────────────────────────────────────────────────────────────────────────────────────

    def __init__(self, http: Transport, org: str, token: TokenSource):
        self.http = http
        self.org = org.rstrip("/")
        self.token = token

    def _call(self, method: str, path: str, body: Any = None, *, absent_ok: bool = False) -> Any:
        headers = {"Authorization": f"Bearer {self.token()}", "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        status, answer = self.http(method, self.org + path, headers=headers, json=body)
        if 200 <= status < 300 or (absent_ok and status == 404):
            return answer
        raise DirectoryError(f"{method} {path} answered {status}", status=status, body=answer)

    def agent_body(self, rec: AgentRecord) -> Dict[str, Any]:
        """The org's agent object for `rec`."""
        return {self.PROFILE_FIELD: {self.NAME_FIELD: rec.name, self.DESCRIPTION_FIELD: rec.description,
                                     self.EXTERNAL_ID_FIELD: rec.ref, self.KIND_FIELD: rec.kind},
                self.OWNERS_FIELD: [{"type": self.OWNER_TYPE, "id": rec.owner_subject}]}

    def find(self, ref: str) -> Optional[str]:
        """The org's id for the agent whose external id is `ref`, or None."""
        query = quote(self.FIND_FILTER.format(ref=ref.replace('"', '\\"')), safe="")
        answer = self._call("GET", f"{self.AGENTS_PATH}?filter={query}")
        found: List[Any] = answer if isinstance(answer, list) else (answer or {}).get(self.LIST_KEY) or []
        for a in found:
            if isinstance(a, Mapping) and (a.get(self.PROFILE_FIELD) or {}).get(self.EXTERNAL_ID_FIELD) == ref:
                return str(a[self.ID_FIELD])
        return None

    def put_agent(self, rec: AgentRecord) -> str:
        if not rec.ref:
            raise DirectoryError("an agent record needs its ref")
        aid = self.find(rec.ref)
        if aid is not None:
            self._call(self.UPDATE_METHOD, self.AGENT_PATH.format(id=quote(aid, safe="")), self.agent_body(rec))
            return aid
        made = self._call("POST", self.AGENTS_PATH, self.agent_body(rec))
        if not isinstance(made, Mapping) or not made.get(self.ID_FIELD):
            raise DirectoryError("the created agent came back without its id", body=made)
        return str(made[self.ID_FIELD])

    def remove_agent(self, provider_agent_id: str) -> None:
        self._call("DELETE", self.AGENT_PATH.format(id=quote(provider_agent_id, safe="")), absent_ok=True)

    def set_credential(self, provider_agent_id: str, jwk: Mapping[str, Any]) -> None:
        if not jwk.get("kid"):
            raise DirectoryError("a credential key needs its kid")
        self._call("POST", self.KEYS_PATH.format(id=quote(provider_agent_id, safe="")), dict(jwk))

    def remove_credential(self, provider_agent_id: str, kid: str) -> None:
        self._call("DELETE", self.KEY_PATH.format(id=quote(provider_agent_id, safe=""), kid=quote(kid, safe="")),
                   absent_ok=True)


@register("org")
class OrgProvider(IdentityProvider):

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "OrgProvider":
        issuer = org_issuer(cfg)
        return cls(**{**_common({**cfg, "issuer": issuer})}, groups_claim=cfg.get("groups_claim") or "groups",
                   capabilities=ORG_CAPABILITIES)

    def directory(self, http: Optional[Transport] = None, *,
                  token: Optional[TokenSource] = None) -> OrgAgentDirectory:
        """The org's agents directory over `http`, authenticated by `token`; both are required."""
        if http is None or token is None:
            raise ProviderError("the agent directory needs a transport and a token source")
        return OrgAgentDirectory(http, org_url(self.config, self.issuer), token)

    def directory_grant(self) -> Optional[Tuple[str, str]]:
        """The org's token endpoint and the block's `directory_scope`; None when the block names no scope."""
        scope = str(self.config.get("directory_scope") or "").strip()
        if not scope:
            return None
        return org_url(self.config, self.issuer) + OrgAgentDirectory.TOKEN_PATH, scope

    def backchannel_endpoints(self) -> Tuple[str, str]:
        """The authorization server's CIBA endpoints, unless the block names its own."""
        if self.config.get("backchannel_authentication_endpoint") and self.config.get("token_endpoint"):
            return super().backchannel_endpoints()
        # An authorization server's endpoints sit under its issuer; the org's own server's under /oauth2.
        base = self.issuer if "/oauth2/" in self.issuer else self.issuer + "/oauth2"
        return base + "/v1/bc/authorize", base + "/v1/token"

    def subject_of(self, claims: Mapping[str, Any]) -> Optional[str]:
        uid = claims.get("uid")
        return str(uid) if uid else super().subject_of(claims)

    def kind_of(self, claims: Mapping[str, Any]) -> str:
        cid, sub = claims.get("cid"), claims.get("sub")
        return "agent" if cid and sub and cid == sub else "person"
