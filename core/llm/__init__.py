"""LLM layer — provider-agnostic model access for the agent runtime.

Agent code depends on THIS package, never on litellm directly, so the backend
(LiteLLM library -> LiteLLM Proxy gateway -> Bedrock/Vertex/Portkey) can change
without touching agents. Toggle provider/model via SSPM_LLM_PROVIDER / SSPM_MODEL
in .suite.
"""
from ..config import LLMSettings, llm_settings
from .client import ChatResult, LLMClient, LLMError, ToolCall

__all__ = ["LLMClient", "LLMError", "ToolCall", "ChatResult",
           "LLMSettings", "llm_settings"]
