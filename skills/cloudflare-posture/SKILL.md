---
name: cloudflare-posture
description: Cloudflare attack-surface enumeration, vulnerable-config rule catalog, and remediation playbook for the sspm harness. Load this when inventorying, auditing, or remediating Cloudflare (account + zones, DNS, SSL/TLS, WAF/firewall, Access, Workers, R2, Tunnels). Token is account-owned (verifies at /accounts/{id}/tokens/verify).
---

# Cloudflare posture

Base URL `CLOUDFLARE_API_URL` (default `https://api.cloudflare.com/client/v4`),
auth `Authorization: Bearer <token>`. The configured token is **account-owned**
(ownership confirmed in auth) → account-scoped endpoints work; account id is
`CLOUDFLARE_ACCOUNT_ID`. Zones auto-discovered when `CLOUDFLARE_ZONE_IDS` blank.

## 1. Attack-surface enumeration (RO)

| Asset kind | Endpoint | Key properties to capture |
|---|---|---|
| `zone` | `GET /zones?account.id={aid}` | id, name, status, paused |
| `dns_record` | `GET /zones/{zid}/dns_records` | type, name, content, proxied, ttl |
| `zone_setting` | `GET /zones/{zid}/settings/ssl`, `/min_tls_version`, `/always_use_https`, `/tls_1_3`, `/automatic_https_rewrites` | value |
| `dnssec` | `GET /zones/{zid}/dnssec` | status |
| `ruleset` | `GET /zones/{zid}/rulesets` | phase, rules (esp. `http_request_firewall_managed`) |
| `firewall_rule` | `GET /zones/{zid}/firewall/rules` (legacy) | action, filter, paused |
| `rate_limit` | `GET /zones/{zid}/rate_limits` | threshold, action |
| `access_app` | `GET /accounts/{aid}/access/apps` | name, domain, type |
| `access_policy` | `GET /accounts/{aid}/access/apps/{app}/policies` | decision, include/require/exclude |
| `worker` | `GET /accounts/{aid}/workers/scripts` | id, routes |
| `r2_bucket` | `GET /accounts/{aid}/r2/buckets` | name, public access |
| `tunnel` | `GET /accounts/{aid}/cfd_tunnel` | name, status, connections |

**Exposure tagging:** proxied DNS records, Access-protected apps → `public` but
fronted; un-proxied A/AAAA records and public R2 buckets → `public` (origin
exposed); settings/rulesets → `private` config objects.

**Relationships:** `dns_record --routes-to--> origin`, `access_app
--exposes--> internal service`, `access_policy --grants--> app`, `zone
--owns--> dns_record`.

## 2. Vulnerable-config rules

| rule_id | Condition | Severity |
|---|---|---|
| `cf.ssl.mode_not_strict` | `settings/ssl.value` in {off, flexible} | HIGH |
| `cf.tls.min_version_weak` | `min_tls_version.value` < `1.2` | MEDIUM |
| `cf.https.not_forced` | `always_use_https.value` == off | MEDIUM |
| `cf.dnssec.disabled` | `dnssec.status` != active | MEDIUM |
| `cf.dns.origin_exposed` | A/AAAA record `proxied == false` for a web origin | MEDIUM (contextual) |
| `cf.waf.no_managed_ruleset` | no enabled rule in `http_request_firewall_managed` | HIGH |
| `cf.waf.no_rate_limit` | zone has no `rate_limits` and serves an app | LOW |
| `cf.access.policy_allow_everyone` | a policy `include` contains `everyone`/no identity requirement | CRITICAL |
| `cf.access.no_policies` | `access_app` with zero policies | HIGH |
| `cf.r2.public_bucket` | bucket has public access enabled | HIGH (contextual) |
| `cf.tunnel.inactive_exposed` | tunnel configured but routing to sensitive svc w/o Access | MEDIUM |

Contextual rules (`origin_exposed`, `public_bucket`) require judgement — only
fire for web-serving origins / buckets not meant to be public.

## 3. Remediation playbook (REM, capture rollback first)

| rule_id | Fix | Rollback value to capture |
|---|---|---|
| `cf.ssl.mode_not_strict` | `PATCH /zones/{zid}/settings/ssl {"value":"strict"}` (use `full` if origin lacks a valid cert) | prior `value` |
| `cf.tls.min_version_weak` | `PATCH /zones/{zid}/settings/min_tls_version {"value":"1.2"}` | prior `value` |
| `cf.https.not_forced` | `PATCH /zones/{zid}/settings/always_use_https {"value":"on"}` | prior `value` |
| `cf.dnssec.disabled` | `PATCH /zones/{zid}/dnssec {"status":"active"}` (user must add DS at registrar) | prior `status` |
| `cf.dns.origin_exposed` | `PATCH /zones/{zid}/dns_records/{id} {"proxied":true}` | prior `proxied` |
| `cf.waf.no_managed_ruleset` | deploy CF managed ruleset via `PUT /zones/{zid}/rulesets/phases/http_request_firewall_managed/entrypoint` | prior ruleset entrypoint |
| `cf.access.policy_allow_everyone` | tighten policy `include` to an identity group/email domain via `PUT /accounts/{aid}/access/apps/{app}/policies/{id}` | prior policy body |

**Notes / blast radius**
- `strict` SSL breaks if the origin cert is invalid/self-signed → prefer `full`
  and flag for the user; verify origin reachability after.
- Forcing `proxied=true` changes the resolved IP and can break non-HTTP services
  on that record — only for web origins.
- Tightening an Access policy can lock out legitimate users — confirm the
  intended identity set first.
