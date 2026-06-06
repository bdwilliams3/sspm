"""Agent runtime: the provider-agnostic tool-calling loop.

An Agent pairs an LLMClient (any provider, via core.llm) with a Toolbox of
deterministic tools. It runs the model, executes the tool calls the model
emits, feeds results back, and repeats until the model stops calling tools or
the turn budget is exhausted. This is the piece that makes the harness
"agentic" rather than a fixed script.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .llm import LLMClient


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict                 # JSON Schema for the arguments object
    fn: Callable[..., Any]

    def schema(self) -> dict:
        """OpenAI function-calling schema; LiteLLM translates per provider."""
        return {"type": "function",
                "function": {"name": self.name,
                             "description": self.description,
                             "parameters": self.parameters}}


class Toolbox:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def add(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def schemas(self) -> list[dict]:
        return [t.schema() for t in self._tools.values()]

    def names(self) -> list[str]:
        return list(self._tools)

    def run(self, name: str, args: dict) -> str:
        """Execute a tool, always returning a string (tool-message content).

        Errors are returned as JSON, not raised, so the model can read the
        failure and recover instead of the loop crashing.
        """
        tool = self._tools.get(name)
        if tool is None:
            return json.dumps({"error": f"unknown tool '{name}'"})
        try:
            result = tool.fn(**(args or {}))
        except TypeError as e:
            return json.dumps({"error": f"bad arguments for '{name}': {e}"})
        except Exception as e:  # tool implementation failure — report, don't crash
            return json.dumps({"error": f"tool '{name}' failed: {e}"})
        return result if isinstance(result, str) else json.dumps(result, default=str)


@dataclass
class AgentResult:
    output: str
    turns: int
    transcript: list[dict] = field(default_factory=list)


EventFn = Optional[Callable[[str, str], None]]


class Agent:
    def __init__(self, client: LLMClient, toolbox: Toolbox, system_prompt: str,
                 *, max_turns: int = 25):
        self.client = client
        self.toolbox = toolbox
        self.system_prompt = system_prompt
        self.max_turns = max_turns

    def run(self, task: str, *, on_event: EventFn = None) -> AgentResult:
        messages: list[dict] = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": task},
        ]
        for turn in range(1, self.max_turns + 1):
            result = self.client.chat(messages, tools=self.toolbox.schemas())
            messages.append(result.assistant_message)

            if on_event and result.content:
                on_event("assistant", result.content)

            if not result.tool_calls:
                return AgentResult(result.content, turn, messages)

            for call in result.tool_calls:
                if on_event:
                    on_event("tool_call", f"{call.name}({json.dumps(call.arguments)})")
                output = self.toolbox.run(call.name, call.arguments)
                if on_event:
                    on_event("tool_result", f"{call.name} -> {output[:300]}")
                messages.append({"role": "tool", "tool_call_id": call.id,
                                 "content": output})

        return AgentResult("(stopped: max turns reached without a final answer)",
                           self.max_turns, messages)
