"""First harness test: can we authenticate to every provider declared in .suite?

Each provider is checked for both its read-only (RO) and remediation (REM)
token. A provider with no token configured is skipped, not failed — so this
suite scales as you add or remove providers. A token that is present but
invalid fails loudly.

Run:   pytest tests/test_auth.py -v        (add -s to print the identities)
"""
from __future__ import annotations

import pytest

from core import auth
from core.config import mask


# --------------------------------------------------------------------------- #
#  GitHub
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("role", ["ro", "rem"])
def test_github_auth(creds, role):
    gh = creds["github"]
    token = gh.token(role)
    if not token:
        pytest.skip(f"github {role} token not set in .suite")

    ident = auth.verify_github(token, role=role, api_url=gh.extra["api_url"])

    assert ident.principal and ident.principal != "?"
    print(f"\n  github[{role}] {mask(token)} -> {ident.principal} "
          f"(type={ident.details.get('type')})")


# --------------------------------------------------------------------------- #
#  Cloudflare
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("role", ["ro", "rem"])
def test_cloudflare_auth(creds, role):
    cf = creds["cloudflare"]
    token = cf.token(role)
    if not token:
        pytest.skip(f"cloudflare {role} token not set in .suite")
    # Skip the REM check when it's the same token as RO (single-token setup).
    if role == "rem" and token == cf.token("ro"):
        pytest.skip("cloudflare rem token is identical to ro token")

    ident = auth.verify_cloudflare(
        token, role=role, api_url=cf.extra["api_url"],
        account_id=cf.extra.get("account_id") or None,
    )

    assert ident.details.get("status") == "active"
    print(f"\n  cloudflare[{role}] {mask(token)} -> {ident.principal} "
          f"(status={ident.details.get('status')}, "
          f"ownership={ident.details.get('ownership')})")


# --------------------------------------------------------------------------- #
#  Jira
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("role", ["ro", "rem"])
def test_jira_auth(creds, role):
    jira = creds["jira"]
    token = jira.token(role)
    if not token:
        pytest.skip(f"jira {role} token not set in .suite")
    if role == "rem" and token == jira.token("ro"):
        pytest.skip("jira rem token is identical to ro token")

    ident = auth.verify_jira(
        email=jira.extra["email"], token=token,
        base_url=jira.extra["base_url"], role=role,
    )

    assert ident.details.get("active") is True
    print(f"\n  jira[{role}] {mask(token)} -> {ident.principal}")


# --------------------------------------------------------------------------- #
#  Coverage guard: at least one provider must actually be configured.
# --------------------------------------------------------------------------- #
def test_at_least_one_provider_configured(creds):
    configured = [name for name, c in creds.items() if c.configured]
    assert configured, "no provider has a read-only token set in .suite"
    print(f"\n  configured providers: {', '.join(configured)}")
