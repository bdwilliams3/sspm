"""Shared phase-1 inventory: run a connector, persist the graph, summarize.

Single code path used by both scan.py (manual CLI) and the agent runtime's
`inventory` tool, so they can never drift. Read-only (RO token).
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .config import PROJECT_ROOT, ProviderCreds
from .connectors import get_connector
from .model import Exposure, dump

OUT = PROJECT_ROOT / "out"


def inventory(provider: str, creds: ProviderCreds,
              out_dir: Path | None = None) -> dict:
    """Enumerate a provider, write out/{assets,relationships,graph}.json,
    and return a JSON-serializable summary."""
    out = Path(out_dir) if out_dir else OUT
    conn = get_connector(provider, creds)
    ident = conn.verify("ro")
    assets, rels = conn.inventory()

    out.mkdir(exist_ok=True)
    dump(assets, out / "assets.json")
    dump(rels, out / "relationships.json")
    graph = {"assets": [a.to_dict() for a in assets],
             "relationships": [r.to_dict() for r in rels]}
    (out / "graph.json").write_text(json.dumps(graph, indent=2, default=str))

    return summarize(provider, str(ident), assets, rels, conn.skipped)


def summarize(provider: str, identity: str, assets, rels, skipped) -> dict:
    by_kind = Counter(a.kind for a in assets)
    public = [{"kind": a.kind, "name": a.name or a.native_id}
              for a in assets if a.exposure is Exposure.PUBLIC]
    return {
        "provider": provider,
        "identity": identity,
        "asset_count": len(assets),
        "relationship_count": len(rels),
        "by_kind": dict(sorted(by_kind.items())),
        "public_assets": public,
        "skipped": skipped,
    }
