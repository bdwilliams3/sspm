#!/usr/bin/env python3
"""Phase-1 runner (deterministic): inventory a provider's attack surface.

    python scan.py --provider cloudflare
    python scan.py --provider cloudflare --json

Read-only. The agent runtime calls the same core.inventory under the hood, so
this CLI and the agent's `inventory` tool can never drift.
"""
from __future__ import annotations

import argparse
import json
import sys

from core.config import all_creds, load_suite
from core.inventory import inventory


def main() -> int:
    ap = argparse.ArgumentParser(description="sspm phase-1 attack-surface inventory")
    ap.add_argument("--provider", default="cloudflare",
                    help="provider key (default: cloudflare)")
    ap.add_argument("--json", action="store_true", help="print the summary as JSON")
    args = ap.parse_args()

    suite = load_suite()
    creds = all_creds(suite).get(args.provider)
    if creds is None:
        return _fail(f"unknown provider '{args.provider}'")
    if not creds.configured:
        return _fail(f"{args.provider}: no RO token set in .suite")

    summary = inventory(args.provider, creds)
    if args.json:
        print(json.dumps(summary, indent=2, default=str))
    else:
        _print(summary)
    return 0


def _print(s: dict) -> None:
    print(f"auth ok: {s['identity']}")
    print(f"\nattack surface: {s['asset_count']} assets, "
          f"{s['relationship_count']} relationships")
    for kind, n in s["by_kind"].items():
        print(f"  {kind:16} {n}")
    print(f"\npublic (internet-reachable): {len(s['public_assets'])}")
    for a in s["public_assets"][:20]:
        print(f"  {a['kind']}: {a['name']}")
    if s["skipped"]:
        print(f"\nskipped {len(s['skipped'])} area(s) (token scope / plan):")
        for sk in s["skipped"]:
            print(f"  - {sk['area']}: {sk['reason'][:90]}")
    print("\nwrote out/graph.json, out/assets.json, out/relationships.json")


def _fail(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
