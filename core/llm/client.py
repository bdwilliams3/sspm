"""LLMClient — thin, provider-agnostic wrapper over LiteLLM.

Normalizes the response into our own ToolCall/ChatResult types so the agent
loop never touches litellm's object shapes directly. Tool schemas use the
OpenAI function-calling format, which LiteLLM translates per provider.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..config import LLMSettings


class LLMError(RuntimeError):
    """An LLM call could not be made or failed at the provider."""


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass
class ChatResult:
    content: str                       # assistant text (may be empty on a tool turn)
    tool_calls: list[ToolCall]         # tools the model wants to run
    assistant_message: dict            # append verbatim back into messages[]
    finish_reason: str = ""
    usage: dict = field(default_factory=dict)


class LLMClient:
    """One chat() interface across Anthropic / Gemini / OpenAI via LiteLLM.

    Provider, model, and key come from LLMSettings (resolved from .suite). The
    key is passed per-call rather than exported to the environment, keeping
    secrets out of the process env — consistent with how .suite is loaded.
    """

    def __init__(self, settings: LLMSettings, *, temperature: float = 0.0,
                 max_tokens: int = 4096):
        if not settings.configured:
            raise LLMError(
                f"LLM not configured: provider '{settings.provider}' needs an "
                f"API key and SSPM_MODEL set in .suite")
        self.settings = settings
        self.temperature = temperature
        self.max_tokens = max_tokens

    def chat(self, messages: list[dict], tools: list[dict] | None = None,
             tool_choice: str = "auto") -> ChatResult:
        try:
            import litellm
        except ImportError as e:  # pragma: no cover
            raise LLMError("litellm not installed (pip install litellm)") from e

        # Drop params a given provider doesn't accept instead of erroring — e.g.
        # OpenAI's GPT-5 family rejects temperature!=1 and renames max_tokens to
        # max_completion_tokens. This keeps the identical loop working across
        # Anthropic / Gemini / OpenAI as you toggle SSPM_MODEL.
        litellm.drop_params = True

        kwargs: dict = dict(
            model=self.settings.litellm_model,
            messages=messages,
            api_key=self.settings.api_key,
            temperature=self.temperature,
            max_tokens=self.max_tokens,
        )
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = tool_choice

        try:
            resp = litellm.completion(**kwargs)
        except Exception as e:  # LiteLLM raises provider-specific errors
            raise LLMError(f"{self.settings.litellm_model} call failed: {e}") from e

        choice = resp.choices[0]
        msg = choice.message

        calls: list[ToolCall] = []
        raw_tool_calls: list[dict] = []
        for tc in (getattr(msg, "tool_calls", None) or []):
            raw_tool_calls.append({
                "id": tc.id, "type": "function",
                "function": {"name": tc.function.name,
                             "arguments": tc.function.arguments},
            })
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {"_raw_arguments": tc.function.arguments}
            calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args))

        # Reconstruct a clean assistant message to append back into messages[],
        # rather than the provider's raw object (which carries vendor-specific
        # fields that other providers choke on).
        assistant_message: dict = {"role": "assistant", "content": msg.content or ""}
        if raw_tool_calls:
            assistant_message["tool_calls"] = raw_tool_calls

        return ChatResult(
            content=msg.content or "",
            tool_calls=calls,
            assistant_message=assistant_message,
            finish_reason=getattr(choice, "finish_reason", "") or "",
            usage=_as_dict(getattr(resp, "usage", None)),
        )


def _as_dict(obj) -> dict:
    if obj is None:
        return {}
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    try:
        return dict(obj)
    except (TypeError, ValueError):
        return {}
