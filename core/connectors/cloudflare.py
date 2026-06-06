"""Cloudflare connector — phase-1 inventory + phase-4 patch apply.

Read path uses the RO token; apply_patch uses the REM token. Each enumeration
area is wrapped so a missing scope or plan limit records a skip instead of
aborting the whole inventory — the configured token may not reach Access,
Workers, R2, etc. See skills/cloudflare-posture for the endpoint/rule mapping.
"""
from __future__ import annotations

import requests

from ..auth import AuthError, Identity, verify_cloudflare
from ..config import ProviderCreds
from ..model import Asset, Exposure, Patch, Relationship
from .base import Connector, register

TIMEOUT = 30

# Zone settings pulled individually (each is its own auditable asset).
_SETTINGS = ("ssl", "min_tls_version", "always_use_https", "tls_1_3",
             "automatic_https_rewrites")


class CloudflareError(RuntimeError):
    """A Cloudflare API call returned success=false or failed to reach the API."""


@register
class CloudflareConnector(Connector):
    provider = "cloudflare"

    def __init__(self, creds: ProviderCreds):
        super().__init__(creds)
        self.api = creds.extra["api_url"].rstrip("/")
        self.account_id = creds.extra.get("account_id", "")
        self._zone_filter = [z.strip() for z in
                             creds.extra.get("zone_ids", "").split(",") if z.strip()]
        self._sessions: dict[str, requests.Session] = {}

    # ----------------------------------------------------------------- http #
    def _session(self, role: str) -> requests.Session:
        if role not in self._sessions:
            token = self.creds.token(role)
            if not token:
                raise CloudflareError(f"no {role} token configured for cloudflare")
            s = requests.Session()
            s.headers.update({"Authorization": f"Bearer {token}"})
            self._sessions[role] = s
        return self._sessions[role]

    def _request(self, method: str, path: str, role: str = "ro", **kw) -> dict:
        url = f"{self.api}{path}"
        try:
            r = self._session(role).request(method, url, timeout=TIMEOUT, **kw)
        except requests.RequestException as e:
            raise CloudflareError(f"{method} {path} failed: {e}") from e
        ct = r.headers.get("content-type", "")
        body = r.json() if ct.startswith("application/json") else {}
        if not body.get("success", False):
            errs = body.get("errors") if body else r.text[:200]
            raise CloudflareError(f"{method} {path} -> HTTP {r.status_code} {errs}")
        return body

    def _get(self, path: str, role: str = "ro", params: dict | None = None) -> dict:
        return self._request("GET", path, role=role, params=params)

    def _get_list(self, path: str, role: str = "ro", params: dict | None = None) -> list:
        """GET a paginated list endpoint, following result_info pagination."""
        params = dict(params or {})
        params.setdefault("per_page", 50)
        page, out = 1, []
        while True:
            params["page"] = page
            body = self._request("GET", path, role=role, params=params)
            out.extend(body.get("result") or [])
            info = body.get("result_info") or {}
            total = info.get("total_pages")
            if not total or page >= total:
                break
            page += 1
        return out

    def _try(self, area: str, fn, *args) -> None:
        """Run an enumeration step; record (don't raise) on a Cloudflare error."""
        try:
            fn(*args)
        except CloudflareError as e:
            self.skipped.append({"area": area, "reason": str(e)})

    # --------------------------------------------------------------- verify #
    def verify(self, role: str = "ro") -> Identity:
        token = self.creds.token(role)
        if not token:
            raise AuthError(f"cloudflare {role}: no token configured")
        return verify_cloudflare(token, role=role, api_url=self.api,
                                 account_id=self.account_id or None)

    # ------------------------------------------------------------ inventory #
    def inventory(self) -> tuple[list[Asset], list[Relationship]]:
        assets: list[Asset] = []
        rels: list[Relationship] = []

        # Account-scoped surface.
        if self.account_id:
            self._try("access", self._inv_access, assets, rels)
            self._try("workers", self._inv_workers, assets)
            self._try("r2", self._inv_r2, assets)
            self._try("tunnels", self._inv_tunnels, assets)
        else:
            self.skipped.append({"area": "account",
                                 "reason": "CLOUDFLARE_ACCOUNT_ID not set"})

        # Zone-scoped surface.
        try:
            zones = self._zones()
        except CloudflareError as e:
            self.skipped.append({"area": "zones", "reason": str(e)})
            zones = []

        for z in zones:
            zid, zname = z.get("id"), z.get("name", "")
            za = Asset(
                provider="cloudflare", kind="zone", native_id=zid, name=zname,
                exposure=Exposure.PUBLIC, account=self.account_id,
                properties={"status": z.get("status"), "paused": z.get("paused"),
                            "name_servers": z.get("name_servers")},
            )
            assets.append(za)
            self._try(f"dns:{zname}", self._inv_dns, assets, rels, zid, za.urn)
            self._try(f"settings:{zname}", self._inv_settings, assets, zid)
            self._try(f"dnssec:{zname}", self._inv_dnssec, assets, zid)
            self._try(f"waf:{zname}", self._inv_waf, assets, zid)
            self._try(f"firewall:{zname}", self._inv_firewall, assets, zid)
            self._try(f"ratelimit:{zname}", self._inv_rate_limits, assets, zid)

        return assets, rels

    # -- zone-level ---------------------------------------------------- #
    def _zones(self) -> list:
        if self._zone_filter:
            return [self._get(f"/zones/{zid}")["result"] for zid in self._zone_filter]
        params = {"account.id": self.account_id} if self.account_id else None
        return self._get_list("/zones", params=params)

    def _inv_dns(self, assets, rels, zid, zone_urn) -> None:
        for rec in self._get_list(f"/zones/{zid}/dns_records"):
            rtype = rec.get("type")
            web = rtype in ("A", "AAAA", "CNAME")
            a = Asset(
                provider="cloudflare", kind="dns_record", native_id=rec["id"],
                name=rec.get("name", ""), exposure=Exposure.PUBLIC,
                account=self.account_id,
                properties={"type": rtype, "content": rec.get("content"),
                            "proxied": rec.get("proxied", False),
                            "ttl": rec.get("ttl"), "zone_id": zid, "web_origin": web},
            )
            assets.append(a)
            rels.append(Relationship(zone_urn, a.urn, "owns"))
            if web and rec.get("content"):
                rels.append(Relationship(
                    a.urn, f"cloudflare:origin:{rec['content']}", "routes-to",
                    {"proxied": rec.get("proxied", False)}))

    def _inv_settings(self, assets, zid) -> None:
        for key in _SETTINGS:
            try:
                body = self._get(f"/zones/{zid}/settings/{key}")
            except CloudflareError as e:
                self.skipped.append({"area": f"setting:{key}", "reason": str(e)})
                continue
            val = (body.get("result") or {}).get("value")
            assets.append(Asset(
                provider="cloudflare", kind="zone_setting",
                native_id=f"{zid}/{key}", name=key, exposure=Exposure.PRIVATE,
                account=self.account_id,
                properties={"setting": key, "value": val, "zone_id": zid}))

    def _inv_dnssec(self, assets, zid) -> None:
        status = (self._get(f"/zones/{zid}/dnssec").get("result") or {}).get("status")
        assets.append(Asset(
            provider="cloudflare", kind="dnssec", native_id=f"{zid}/dnssec",
            name="dnssec", exposure=Exposure.PRIVATE, account=self.account_id,
            properties={"status": status, "zone_id": zid}))

    def _inv_waf(self, assets, zid) -> None:
        # The managed-WAF entrypoint for this zone; absent/forbidden on free plans.
        try:
            body = self._get(
                f"/zones/{zid}/rulesets/phases/http_request_firewall_managed/entrypoint")
            rules = (body.get("result") or {}).get("rules") or []
            enabled = [r for r in rules if r.get("enabled", True)]
            props = {"zone_id": zid, "rules_total": len(rules),
                     "rules_enabled": len(enabled), "entrypoint": "present"}
        except CloudflareError as e:
            props = {"zone_id": zid, "rules_total": 0, "rules_enabled": 0,
                     "entrypoint": "absent", "detail": str(e)[:120]}
        assets.append(Asset(
            provider="cloudflare", kind="waf_config", native_id=f"{zid}/waf_managed",
            name="managed_waf", exposure=Exposure.PRIVATE, account=self.account_id,
            properties=props))

    def _inv_firewall(self, assets, zid) -> None:
        for fr in self._get_list(f"/zones/{zid}/firewall/rules"):
            assets.append(Asset(
                provider="cloudflare", kind="firewall_rule", native_id=fr["id"],
                name=fr.get("description", ""), exposure=Exposure.PRIVATE,
                account=self.account_id,
                properties={"action": fr.get("action"), "paused": fr.get("paused"),
                            "zone_id": zid}))

    def _inv_rate_limits(self, assets, zid) -> None:
        for rl in self._get_list(f"/zones/{zid}/rate_limits"):
            assets.append(Asset(
                provider="cloudflare", kind="rate_limit", native_id=rl["id"],
                name=rl.get("description", ""), exposure=Exposure.PRIVATE,
                account=self.account_id,
                properties={"threshold": rl.get("threshold"),
                            "action": (rl.get("action") or {}).get("mode"),
                            "zone_id": zid}))

    # -- account-level ------------------------------------------------- #
    def _inv_access(self, assets, rels) -> None:
        apps = self._get_list(f"/accounts/{self.account_id}/access/apps")
        for app in apps:
            app_asset = Asset(
                provider="cloudflare", kind="access_app", native_id=app["id"],
                name=app.get("name", ""), exposure=Exposure.PUBLIC,
                account=self.account_id,
                properties={"domain": app.get("domain"), "type": app.get("type")})
            assets.append(app_asset)
            if app.get("domain"):
                rels.append(Relationship(
                    app_asset.urn, f"cloudflare:service:{app['domain']}", "exposes"))
            try:
                policies = self._get_list(
                    f"/accounts/{self.account_id}/access/apps/{app['id']}/policies")
            except CloudflareError as e:
                self.skipped.append({"area": f"access_policies:{app['id']}",
                                     "reason": str(e)})
                continue
            for p in policies:
                pol = Asset(
                    provider="cloudflare", kind="access_policy", native_id=p["id"],
                    name=p.get("name", ""), exposure=Exposure.PRIVATE,
                    account=self.account_id,
                    properties={"decision": p.get("decision"),
                                "include": p.get("include"),
                                "require": p.get("require"),
                                "exclude": p.get("exclude"), "app_id": app["id"]})
                assets.append(pol)
                rels.append(Relationship(pol.urn, app_asset.urn, "grants"))

    def _inv_workers(self, assets) -> None:
        for w in self._get(f"/accounts/{self.account_id}/workers/scripts").get("result") or []:
            assets.append(Asset(
                provider="cloudflare", kind="worker", native_id=w.get("id"),
                name=w.get("id", ""), exposure=Exposure.PUBLIC,
                account=self.account_id,
                properties={"created_on": w.get("created_on"),
                            "modified_on": w.get("modified_on")}))

    def _inv_r2(self, assets) -> None:
        res = self._get(f"/accounts/{self.account_id}/r2/buckets").get("result") or {}
        buckets = res.get("buckets", []) if isinstance(res, dict) else res
        for b in buckets:
            name = b.get("name")
            public = None
            try:
                md = self._get(
                    f"/accounts/{self.account_id}/r2/buckets/{name}/domains/managed")
                public = bool((md.get("result") or {}).get("enabled"))
            except CloudflareError:
                public = None  # couldn't determine; leave unknown
            assets.append(Asset(
                provider="cloudflare", kind="r2_bucket", native_id=name, name=name,
                exposure=Exposure.PUBLIC if public else Exposure.PRIVATE,
                account=self.account_id,
                properties={"public_access": public,
                            "creation_date": b.get("creation_date")}))

    def _inv_tunnels(self, assets) -> None:
        for t in self._get_list(f"/accounts/{self.account_id}/cfd_tunnel"):
            assets.append(Asset(
                provider="cloudflare", kind="tunnel", native_id=t.get("id"),
                name=t.get("name", ""), exposure=Exposure.INTERNAL,
                account=self.account_id,
                properties={"status": t.get("status"),
                            "connections": len(t.get("connections") or [])}))

    # ----------------------------------------------------------- apply_patch #
    def apply_patch(self, patch: Patch) -> Patch:
        if patch.mode != "apply":
            patch.result = "proposed (no change applied)"
            return patch

        action = patch.action or {}
        method = str(action.get("http", "")).upper()
        path = action.get("path")
        if not method or not path:
            raise CloudflareError("patch.action requires 'http' and 'path'")

        # Capture rollback (prior state) if the remediator didn't already.
        if not patch.rollback:
            try:
                cur = self._get(path, role="rem").get("result", {})
                prior = {"value": cur["value"]} if isinstance(cur, dict) and "value" in cur else cur
                patch.rollback = {"http": method, "path": path, "body": prior}
            except CloudflareError:
                patch.rollback = {"note": "could not capture prior state"}

        self._request(method, path, role="rem", json=action.get("body"))
        patch.applied = True
        patch.result = "applied"
        return patch
