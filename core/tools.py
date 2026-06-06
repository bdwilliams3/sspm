"""Connector -> Tool bridge: exposes the deterministic core as agent tools.

These are the only actions the model can take. Read tools (list_providers,
inventory, read_artifact, write_artifact) are always present; the write tool
(apply_patch) is added only when allow_write=True (phase 4).
"""
from __future__ import annotations

import json

from .agent import Tool, Toolbox
from .config import PROJECT_ROOT, all_creds
from .connectors import get_connector
from .inventory import inventory as run_inventory
from .model import Patch

OUT = PROJECT_ROOT / "out"


def build_toolbox(suite: dict, *, allow_write: bool = False) -> Toolbox:
    creds = all_creds(suite)
    tb = Toolbox()

    def list_providers() -> dict:
        return {n: {"configured": c.configured,
                    "has_remediation_token": bool(c.rem_token)}
                for n, c in creds.items()}

    tb.add(Tool(
        "list_providers",
        "List providers and whether each has a read (RO) and remediation (REM) token.",
        {"type": "object", "properties": {}, "additionalProperties": False},
        list_providers))

    def inventory(provider: str) -> dict:
        c = creds.get(provider)
        if c is None:
            return {"error": f"unknown provider '{provider}'"}
        if not c.configured:
            return {"error": f"provider '{provider}' has no RO token in .suite"}
        return run_inventory(provider, c, OUT)

    tb.add(Tool(
        "inventory",
        "Enumerate a provider's attack surface read-only. Writes out/graph.json "
        "and returns a summary (asset counts by kind, public assets, skipped areas).",
        {"type": "object",
         "properties": {"provider": {"type": "string",
                                     "description": "provider key, e.g. 'cloudflare'"}},
         "required": ["provider"], "additionalProperties": False},
        inventory))

    def read_artifact(name: str):
        p = OUT / f"{name}.json"
        if not p.exists():
            return {"error": f"out/{name}.json not found — run an earlier phase first"}
        return json.loads(p.read_text())

    tb.add(Tool(
        "read_artifact",
        "Read an out/ artifact as JSON: 'graph', 'assets', 'relationships', "
        "'findings', 'chains', or 'patches'.",
        {"type": "object",
         "properties": {"name": {"type": "string"}},
         "required": ["name"], "additionalProperties": False},
        read_artifact))

    def write_artifact(name: str, content) -> dict:
        OUT.mkdir(exist_ok=True)
        (OUT / f"{name}.json").write_text(json.dumps(content, indent=2, default=str))
        return {"ok": True, "path": f"out/{name}.json",
                "items": len(content) if isinstance(content, list) else None}

    tb.add(Tool(
        "write_artifact",
        "Persist phase output to out/<name>.json (e.g. 'findings', 'chains', "
        "'patches'). Content must be JSON (a list or object).",
        {"type": "object",
         "properties": {"name": {"type": "string"}, "content": {}},
         "required": ["name", "content"], "additionalProperties": False},
        write_artifact))

    if allow_write:
        tb.add(_apply_patch_tool(creds))
    return tb


def _apply_patch_tool(creds) -> Tool:
    def apply_patch(provider: str, patch: dict) -> dict:
        c = creds.get(provider)
        if c is None or not c.rem_token:
            return {"error": f"provider '{provider}' has no remediation (REM) token"}
        conn = get_connector(provider, c)
        p = Patch(
            finding_id=patch.get("finding_id", ""), provider=provider,
            title=patch.get("title", ""), method=patch.get("method", "api"),
            action=patch.get("action", {}), rollback=patch.get("rollback", {}),
            mode=patch.get("mode", "propose"),
        )
        return conn.apply_patch(p).to_dict()

    return Tool(
        "apply_patch",
        "Apply a remediation patch via the provider's REM token (propose mode is a "
        "no-op that returns the plan). Captures rollback before mutating. The patch's "
        "'mode' field (propose|apply) governs whether the change is actually written.",
        {"type": "object",
         "properties": {
             "provider": {"type": "string"},
             "patch": {"type": "object",
                       "description": "finding_id, title, method, "
                                      "action{http,path,body}, rollback, mode"}},
         "required": ["provider", "patch"], "additionalProperties": False},
        apply_patch)
