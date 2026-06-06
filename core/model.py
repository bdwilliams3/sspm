"""Normalized data model shared by every connector, agent, and skill.

This is the harness's lingua franca. Connectors emit Assets + Relationships
(the attack surface), the auditor emits Findings, the threat modeler emits
ExploitChains, and the remediator emits Patches. Everything serializes to
plain dicts so artifacts land as JSON under out/.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEV_RANK[self]

    def __lt__(self, other: "Severity") -> bool:  # enables sorting
        return self.rank < other.rank


_SEV_RANK = {
    Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2,
    Severity.HIGH: 3, Severity.CRITICAL: 4,
}


class Exposure(str, Enum):
    """How reachable an asset is — the spine of attack-surface reasoning."""
    PUBLIC = "public"        # reachable from the internet
    INTERNAL = "internal"    # reachable within the tenant/account
    PRIVATE = "private"      # not network-reachable (config object, identity)
    UNKNOWN = "unknown"


# --------------------------------------------------------------------------- #
#  Attack surface: Assets (nodes) + Relationships (edges)
# --------------------------------------------------------------------------- #
@dataclass
class Asset:
    provider: str                 # github | cloudflare | jira
    kind: str                     # repo | zone | dns_record | access_app | project ...
    native_id: str                # provider-native id (repo full_name, zone id, ...)
    name: str = ""
    exposure: Exposure = Exposure.UNKNOWN
    account: str = ""             # org / account id / site
    properties: dict = field(default_factory=dict)  # raw config used by rules
    discovered_at: str = field(default_factory=_now)

    @property
    def urn(self) -> str:
        """Stable cross-provider identifier: provider:kind:native_id."""
        return f"{self.provider}:{self.kind}:{self.native_id}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["urn"] = self.urn
        d["exposure"] = self.exposure.value
        return d


@dataclass
class Relationship:
    """A directed trust/reachability edge — the threat modeler walks these."""
    src_urn: str
    dst_urn: str
    kind: str                     # routes-to | grants | can-assume | exposes | owns
    properties: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- #
#  Findings: vulnerable config
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    provider: str
    rule_id: str                  # e.g. cf.ssl.mode_not_strict
    title: str
    severity: Severity
    asset_urn: str
    description: str = ""
    evidence: dict = field(default_factory=dict)   # observed values proving it
    remediation: str = ""                           # human summary of the fix
    references: list[str] = field(default_factory=list)
    status: str = "open"          # open | mitigated | accepted | false_positive
    detected_at: str = field(default_factory=_now)

    @property
    def id(self) -> str:
        """Deterministic id so re-scans dedup instead of duplicating."""
        h = hashlib.sha256(f"{self.rule_id}|{self.asset_urn}".encode()).hexdigest()
        return f"FND-{h[:12]}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["id"] = self.id
        d["severity"] = self.severity.value
        return d


# --------------------------------------------------------------------------- #
#  Threat model: exploit chains over the graph
# --------------------------------------------------------------------------- #
@dataclass
class ExploitStep:
    asset_urn: str
    technique: str                # short description of the move
    finding_id: str = ""          # finding that enables this step, if any
    mitre: str = ""               # ATT&CK technique id, e.g. T1190


@dataclass
class ExploitChain:
    name: str
    severity: Severity
    steps: list[ExploitStep]
    narrative: str = ""
    likelihood: str = "possible"  # unlikely | possible | likely
    created_at: str = field(default_factory=_now)

    @property
    def id(self) -> str:
        key = "->".join(s.asset_urn for s in self.steps)
        return f"CHN-{hashlib.sha256(key.encode()).hexdigest()[:12]}"

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "severity": self.severity.value,
            "likelihood": self.likelihood, "narrative": self.narrative,
            "steps": [asdict(s) for s in self.steps], "created_at": self.created_at,
        }


# --------------------------------------------------------------------------- #
#  Remediation: patches with rollback
# --------------------------------------------------------------------------- #
@dataclass
class Patch:
    finding_id: str
    provider: str
    title: str
    method: str                   # api | iac | cli
    action: dict                  # what to do: {http, path, body} or {cmd} or {file,diff}
    rollback: dict = field(default_factory=dict)   # how to undo (prior state)
    mode: str = "propose"         # propose | apply
    applied: bool = False
    result: str = ""              # outcome once applied/verified
    created_at: str = field(default_factory=_now)

    def to_dict(self) -> dict:
        return asdict(self)


def dump(objs, path) -> None:
    """Write a list of model objects (or dicts) to JSON."""
    serial = [o.to_dict() if hasattr(o, "to_dict") else o for o in objs]
    with open(path, "w") as f:
        json.dump(serial, f, indent=2, default=str)
