"""Any standards-based OIDC provider: discovery, JWKS and a configurable groups claim.

Capabilities beyond discovery are what its block declares (`capabilities`), since a generic
provider's support varies; the groups capability follows from naming a `groups_claim`.
"""
from __future__ import annotations

from typing import Any, Mapping

from . import Capability, IdentityProvider, ProviderError, register


def _common(cfg: Mapping[str, Any]) -> dict:
    if not cfg.get("issuer"):
        raise ProviderError("an identity provider needs an issuer")
    return {"issuer": str(cfg["issuer"]), "audience": cfg.get("audience") or None,
            "jwks_uri": cfg.get("jwks_uri") or None,
            "jwks": cfg.get("jwks") if isinstance(cfg.get("jwks"), dict) else None,
            "namespace": cfg.get("namespace") or None, "config": dict(cfg)}


@register("oidc")
class GenericOidcProvider(IdentityProvider):

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "GenericOidcProvider":
        groups = cfg.get("groups_claim") or None
        # A capability this module has no code for is not claimed, whatever the block lists: the agent
        # directory is a provider-specific API, not a standard a generic provider can be assumed to speak.
        caps = (Capability.DISCOVERY | Capability.parse(cfg.get("capabilities") or ()))             & ~Capability.AGENT_DIRECTORY
        if groups:
            caps |= Capability.GROUPS
        return cls(**_common(cfg), groups_claim=groups, capabilities=caps)
