"""Origin, Agience's own provider and the default: a standard OIDC issuer.

Its keys come from the authority manifest's origin anchor (inline), or discovery. Origin needs no
provisioning (it holds the directory itself), signs agents and personas in its own sessions, and
offers token exchange, private_key_jwt and DPoP, step-up through its own pages and back-channel
logout.
"""
from __future__ import annotations

from typing import Any, Mapping

from . import Capability, IdentityProvider, register
from .oidc import _common

ORIGIN_CAPABILITIES = (Capability.DISCOVERY | Capability.GROUPS | Capability.TOKEN_EXCHANGE
                       | Capability.PRIVATE_KEY_JWT | Capability.DPOP | Capability.ACR_STEP_UP
                       | Capability.BACKCHANNEL_LOGOUT)


@register("origin")
class OriginProvider(IdentityProvider):

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "OriginProvider":
        return cls(**_common(cfg), groups_claim=cfg.get("groups_claim") or "groups",
                   capabilities=ORIGIN_CAPABILITIES)

    def kind_of(self, claims: Mapping[str, Any]) -> str:
        """`principal_type` "service" (a service acting as itself) or "agent" names an agent; a
        person's token, and a delegation acting for a person, name the person."""
        t = str(claims.get("principal_type") or "").lower()
        return "agent" if t in ("agent", "service") else "person"
