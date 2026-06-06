"""Load and resolve credentials from the git-ignored .suite file.

.suite is shell-sourceable (KEY="value"), but we parse it directly rather
than sourcing it so we never execute arbitrary shell and never need the
secrets in this process's real environment.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

# Project root = parent of this package dir.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SUITE_PATH = PROJECT_ROOT / ".suite"

# A token role -> ordered list of candidate keys in .suite. First match wins.
# Read-only tokens drive inventory/findings; remediation tokens have write access.
_TOKEN_KEYS: dict[str, dict[str, list[str]]] = {
    "github": {
        "ro": ["GH_RO_TOKEN", "GITHUB_RO_TOKEN", "GITHUB_TOKEN"],
        "rem": ["GH_REM_TOKEN", "GITHUB_REM_TOKEN"],
    },
    "cloudflare": {
        "ro": ["CF_RO_TOKEN", "CLOUDFLARE_RO_TOKEN", "CLOUDFLARE_API_TOKEN"],
        "rem": ["CF_REM_TOKEN", "CLOUDFLARE_REM_TOKEN", "CLOUDFLARE_API_TOKEN"],
    },
    "jira": {
        "ro": ["JIRA_RO_TOKEN", "JIRA_API_TOKEN"],
        "rem": ["JIRA_REM_TOKEN", "JIRA_API_TOKEN"],
    },
}

_LINE_RE = re.compile(r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$""")


def load_suite(path: str | Path | None = None) -> dict[str, str]:
    """Parse a .suite file into a flat dict. Comments/blank lines ignored.

    Surrounding single or double quotes are stripped. Inline trailing
    comments after an unquoted value are NOT stripped (keep values simple).
    """
    p = Path(path) if path else DEFAULT_SUITE_PATH
    if not p.exists():
        raise FileNotFoundError(f".suite not found at {p}")

    out: dict[str, str] = {}
    for raw in p.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE_RE.match(line)
        if not m:
            continue
        key, val = m.group(1), m.group(2).strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        out[key] = val
    return out


def _first(suite: dict[str, str], keys: list[str]) -> str | None:
    for k in keys:
        v = suite.get(k)
        if v:
            return v
    return None


def mask(secret: str | None) -> str:
    """Render a secret safe for logs: first/last 4 chars only."""
    if not secret:
        return "<missing>"
    if len(secret) <= 12:
        return "****"
    return f"{secret[:4]}…{secret[-4:]}"


@dataclass(frozen=True)
class ProviderCreds:
    provider: str
    ro_token: str | None
    rem_token: str | None
    extra: dict[str, str]

    @property
    def configured(self) -> bool:
        """True if at least a read-only token is present."""
        return bool(self.ro_token)

    def token(self, role: str = "ro") -> str | None:
        return self.ro_token if role == "ro" else self.rem_token


def github_creds(suite: dict[str, str]) -> ProviderCreds:
    return ProviderCreds(
        provider="github",
        ro_token=_first(suite, _TOKEN_KEYS["github"]["ro"]),
        rem_token=_first(suite, _TOKEN_KEYS["github"]["rem"]),
        extra={
            "org": suite.get("GITHUB_ORG", ""),
            "user": suite.get("GITHUB_USER", ""),
            "api_url": suite.get("GITHUB_API_URL", "https://api.github.com"),
        },
    )


def cloudflare_creds(suite: dict[str, str]) -> ProviderCreds:
    return ProviderCreds(
        provider="cloudflare",
        ro_token=_first(suite, _TOKEN_KEYS["cloudflare"]["ro"]),
        rem_token=_first(suite, _TOKEN_KEYS["cloudflare"]["rem"]),
        extra={
            "account_id": suite.get("CLOUDFLARE_ACCOUNT_ID", ""),
            "zone_ids": suite.get("CLOUDFLARE_ZONE_IDS", ""),
            "api_url": suite.get("CLOUDFLARE_API_URL", "https://api.cloudflare.com/client/v4"),
        },
    )


def jira_creds(suite: dict[str, str]) -> ProviderCreds:
    return ProviderCreds(
        provider="jira",
        ro_token=_first(suite, _TOKEN_KEYS["jira"]["ro"]),
        rem_token=_first(suite, _TOKEN_KEYS["jira"]["rem"]),
        extra={
            "base_url": suite.get("JIRA_BASE_URL", "").rstrip("/"),
            "email": suite.get("JIRA_EMAIL", ""),
            "project_key": suite.get("JIRA_PROJECT_KEY", ""),
        },
    )


def all_creds(suite: dict[str, str]) -> dict[str, ProviderCreds]:
    return {
        "github": github_creds(suite),
        "cloudflare": cloudflare_creds(suite),
        "jira": jira_creds(suite),
    }


# --------------------------------------------------------------------------- #
#  LLM provider settings — drives the agent runtime's model toggle.
# --------------------------------------------------------------------------- #
# .suite key holding the API key for each provider (also LiteLLM's env names).
_LLM_KEY = {
    "anthropic": "ANTHROPIC_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "openai": "OPENAI_API_KEY",
}


@dataclass(frozen=True)
class LLMSettings:
    provider: str          # anthropic | gemini | openai
    model: str             # provider-native model id, e.g. claude-opus-4-8
    api_key: str | None

    @property
    def litellm_model(self) -> str:
        """LiteLLM's provider-prefixed model string, e.g. anthropic/claude-opus-4-8."""
        return f"{self.provider}/{self.model}"

    @property
    def configured(self) -> bool:
        return bool(self.api_key and self.model)


def llm_settings(suite: dict[str, str]) -> LLMSettings:
    provider = (suite.get("SSPM_LLM_PROVIDER") or "anthropic").strip().lower()
    model = (suite.get("SSPM_MODEL") or "").strip()
    api_key = suite.get(_LLM_KEY.get(provider, ""), "") or None
    return LLMSettings(provider=provider, model=model, api_key=api_key)
