"""Connector contract. Every provider implements this so the agents and the
orchestrator can treat providers uniformly.

Read path (RO token):   verify() -> inventory()
Write path (REM token):  apply_patch()

Auditing is deliberately NOT a connector method — rules live in the per-provider
skills and run against the raw config captured in Asset.properties, so detection
logic stays declarative and reviewable rather than buried in API code.
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from ..auth import Identity
from ..config import ProviderCreds
from ..model import Asset, Patch, Relationship


class Connector(ABC):
    #: provider key, e.g. "github" — set on each subclass
    provider: str = ""

    def __init__(self, creds: ProviderCreds):
        self.creds = creds
        #: areas that couldn't be read (token scope / plan), not fatal
        self.skipped: list[dict] = []

    # -- read path (RO) ---------------------------------------------------- #
    @abstractmethod
    def verify(self, role: str = "ro") -> Identity:
        """Confirm the token authenticates. Reuses core.auth.verify_*."""

    @abstractmethod
    def inventory(self) -> tuple[list[Asset], list[Relationship]]:
        """Enumerate the attack surface as normalized assets + trust edges.

        Must use the RO token only. Captures the raw config each rule needs
        under Asset.properties so the auditor never has to call the API again.
        """

    # -- write path (REM) -------------------------------------------------- #
    @abstractmethod
    def apply_patch(self, patch: Patch) -> Patch:
        """Execute a Patch with the REM token, capturing prior state into
        patch.rollback before mutating. Returns the patch with applied/result
        populated. Must be a no-op (and say so) when patch.mode == 'propose'.
        """


# --------------------------------------------------------------------------- #
#  Registry — connectors self-register so the orchestrator can discover them.
# --------------------------------------------------------------------------- #
REGISTRY: dict[str, type[Connector]] = {}


def register(cls: type[Connector]) -> type[Connector]:
    if not cls.provider:
        raise ValueError(f"{cls.__name__} must set a provider key")
    REGISTRY[cls.provider] = cls
    return cls


def get_connector(provider: str, creds: ProviderCreds) -> Connector:
    if provider not in REGISTRY:
        raise KeyError(f"no connector registered for '{provider}' "
                       f"(have: {', '.join(REGISTRY) or 'none'})")
    return REGISTRY[provider](creds)
