"""Lightweight authenticated identity checks for each provider.

Each verify_* makes one cheap authenticated call and returns a normalized
``Identity`` describing who/what the token authenticates as. They raise
``AuthError`` on any failure so callers get a clear signal. These are reused
by the connectors later, not just the tests.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import requests

TIMEOUT = 15


class AuthError(RuntimeError):
    """Raised when a credential fails to authenticate."""


@dataclass
class Identity:
    provider: str
    role: str          # "ro" or "rem"
    principal: str     # login / token name / account email
    details: dict = field(default_factory=dict)

    def __str__(self) -> str:
        return f"{self.provider}[{self.role}] -> {self.principal}"


def _get(url: str, headers: dict, *, auth=None) -> requests.Response:
    try:
        return requests.get(url, headers=headers, auth=auth, timeout=TIMEOUT)
    except requests.RequestException as e:
        raise AuthError(f"request to {url} failed: {e}") from e


def verify_github(token: str, role: str = "ro",
                  api_url: str = "https://api.github.com") -> Identity:
    """GET /user — returns the authenticated login. Works for fine-grained PATs."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    r = _get(f"{api_url.rstrip('/')}/user", headers)
    if r.status_code != 200:
        raise AuthError(f"github {role}: HTTP {r.status_code} {r.text[:200]}")
    data = r.json()
    # Surface the token's granted scopes when GitHub reports them (classic PATs).
    scopes = r.headers.get("x-oauth-scopes", "")
    return Identity(
        provider="github", role=role, principal=data.get("login", "?"),
        details={"id": data.get("id"), "type": data.get("type"), "scopes": scopes},
    )


def verify_cloudflare(token: str, role: str = "ro",
                      api_url: str = "https://api.cloudflare.com/client/v4",
                      account_id: str | None = None) -> Identity:
    """Confirm the token is active & valid via the tokens/verify endpoint.

    Cloudflare has two token ownerships that verify at different paths:
      - user-owned    -> /user/tokens/verify
      - account-owned -> /accounts/{account_id}/tokens/verify
    We try the account-scoped path first when an account_id is available
    (account-owned 401s with code 1000 on the user path), then fall back.
    """
    headers = {"Authorization": f"Bearer {token}"}
    base = api_url.rstrip("/")
    endpoints = []
    if account_id:
        endpoints.append(("account", f"{base}/accounts/{account_id}/tokens/verify"))
    endpoints.append(("user", f"{base}/user/tokens/verify"))

    last = ""
    for scope, url in endpoints:
        r = _get(url, headers)
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if r.status_code == 200 and body.get("success"):
            result = body.get("result", {})
            return Identity(
                provider="cloudflare", role=role,
                principal=f"token:{result.get('id', '?')}",
                details={"status": result.get("status"),
                         "expires_on": result.get("expires_on"),
                         "ownership": scope},
            )
        last = f"{scope}-scope HTTP {r.status_code} {body.get('errors') if body else r.text[:200]}"
    raise AuthError(f"cloudflare {role}: {last}")


def verify_jira(email: str, token: str, base_url: str, role: str = "ro") -> Identity:
    """GET /rest/api/3/myself — basic auth (email:token) returns the account."""
    if not base_url:
        raise AuthError("jira: JIRA_BASE_URL not set")
    headers = {"Accept": "application/json"}
    r = _get(f"{base_url.rstrip('/')}/rest/api/3/myself", headers, auth=(email, token))
    if r.status_code != 200:
        raise AuthError(f"jira {role}: HTTP {r.status_code} {r.text[:200]}")
    data = r.json()
    return Identity(
        provider="jira", role=role,
        principal=data.get("emailAddress") or data.get("displayName", "?"),
        details={"accountId": data.get("accountId"),
                 "active": data.get("active")},
    )
