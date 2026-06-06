#!/usr/bin/env python3
"""sspm agentic runtime — run a pipeline phase under the configured model.

    python harness.py --phase map
    SSPM_LLM_PROVIDER=gemini SSPM_MODEL=<id> python harness.py --phase map

The model drives the loop, acting only through the deterministic tools
(inventory, read/write artifact, apply_patch). Switch providers by changing
SSPM_LLM_PROVIDER / SSPM_MODEL in .suite — the loop is identical.

Phases:  map | audit | threat | remediate
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from core.agent import Agent
from core.config import llm_settings, load_suite
from core.llm import LLMClient, LLMError
from core.tools import build_toolbox

ROOT = Path(__file__).resolve().parent

# phase -> (agents/<name>.md system prompt, default task)
PHASES = {
    "map": ("attack-surface-mapper",
            "Inventory the attack surface for every configured provider, then "
            "summarize the public assets and trust edges you found."),
    "audit": ("config-auditor",
              "Read out/graph.json, audit it against the posture rules, and write "
              "the findings to out/findings.json. Summarize by severity."),
    "threat": ("threat-modeler",
               "Read out/graph.json and out/findings.json, construct ranked exploit "
               "chains, and write them to out/chains.json. Summarize the top chains."),
    "remediate": ("remediator",
                  "Read out/findings.json and out/chains.json, build remediation "
                  "patches honoring SSPM_PATCH_MODE, and write out/patches.json."),
}


def load_system_prompt(agent_name: str, toolbox) -> str:
    """Agent markdown body (frontmatter stripped) plus a runtime preamble that
    makes the function tools authoritative over any code-execution phrasing."""
    md = (ROOT / "agents" / f"{agent_name}.md").read_text()
    m = re.match(r"^---\n.*?\n---\n", md, re.DOTALL)
    body = md[m.end():].strip() if m else md.strip()

    preamble = (
        "## Runtime\n"
        "You are running in the sspm standalone agent runtime. You act ONLY by "
        "calling the provided function tools — you cannot run a shell, import "
        "modules, or write Python. Where the instructions below mention calling "
        "code like `core.connectors...`, use the equivalent tool instead "
        f"(available tools: {', '.join(toolbox.names())}). Use `inventory` to "
        "enumerate, `read_artifact`/`write_artifact` to move data between phases, "
        "and finish by replying with a concise summary and no further tool calls.\n"
    )
    return f"{preamble}\n{body}"


def main() -> int:
    ap = argparse.ArgumentParser(description="sspm agentic runtime")
    ap.add_argument("--phase", choices=list(PHASES), default="map")
    ap.add_argument("--task", help="override the default task for the phase")
    ap.add_argument("--max-turns", type=int, default=25)
    args = ap.parse_args()

    suite = load_suite()
    settings = llm_settings(suite)
    if not settings.configured:
        return _fail(f"LLM not configured: set SSPM_MODEL and the API key for "
                     f"provider '{settings.provider}' in .suite")

    try:
        client = LLMClient(settings)
    except LLMError as e:
        return _fail(str(e))

    agent_name, default_task = PHASES[args.phase]
    allow_write = args.phase == "remediate"
    toolbox = build_toolbox(suite, allow_write=allow_write)
    system_prompt = load_system_prompt(agent_name, toolbox)

    print(f"[{args.phase}] {agent_name} via {settings.litellm_model}"
          f"{'  (write enabled)' if allow_write else ''}\n")

    agent = Agent(client, toolbox, system_prompt, max_turns=args.max_turns)
    result = agent.run(args.task or default_task, on_event=_event)

    print("\n" + "=" * 64)
    print(result.output)
    print("=" * 64)
    print(f"[{result.turns} turns]")
    return 0


def _event(kind: str, text: str) -> None:
    tag = {"assistant": "…", "tool_call": "→", "tool_result": "←"}.get(kind, kind)
    print(f"  {tag} {text}")


def _fail(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
