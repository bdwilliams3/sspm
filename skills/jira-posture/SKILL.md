---
name: jira-posture
description: Jira (Atlassian Cloud) attack-surface enumeration, vulnerable-config rule catalog, and remediation playbook for the sspm harness. Load this when inventorying, auditing, or remediating Jira (projects, permission schemes, public/anonymous access, sharing, webhooks). Jira also doubles as the findings sink (JIRA_PROJECT_KEY).
---

# Jira posture

Base URL `JIRA_BASE_URL` (e.g. `https://aispm.atlassian.net`), auth = HTTP
Basic (`JIRA_EMAIL`:`JIRA_API_TOKEN`). REST v3 under `/rest/api/3`.

> Scope note: some tenant-wide security settings (org 2FA/SSO, public sign-up)
> live in **Atlassian admin** (`admin.atlassian.com`, org API), which a project
> API token can't read. Audit what the token can see; flag the rest as
> "verify in Atlassian admin" rather than asserting.

## 1. Attack-surface enumeration (RO)

| Asset kind | Endpoint | Key properties |
|---|---|---|
| `myself` | `GET /rest/api/3/myself` | accountId, active (auth principal) |
| `project` | `GET /rest/api/3/project/search` | key, name, isPrivate, projectTypeKey |
| `permission_scheme` | `GET /rest/api/3/permissionscheme?expand=permissions` | holder type/value per permission |
| `project_role` | `GET /rest/api/3/project/{key}/role` + actors | role → actors (users/groups) |
| `permission_grant` | `GET /rest/api/3/mypermissions?permissions=...` | BROWSE_PROJECTS, ADMINISTER, etc. |
| `dashboard` / `filter` | `GET /rest/api/3/dashboard`, `/filter/search?expand=sharePermissions` | sharePermissions (global/public) |
| `webhook` | `GET /rest/api/3/webhook` | url, events, secret presence |

**Exposure:** projects readable by `anyone`/anonymous → `public`; filters or
dashboards with global/public share → `public`; schemes/roles → `private`
config. **Relationships:** `permission_scheme --grants--> project`,
`project_role --grants--> project`, `filter --exposes--> issue data`.

## 2. Vulnerable-config rules

| rule_id | Condition | Severity |
|---|---|---|
| `jira.project.anonymous_browse` | a project's permission scheme grants `BROWSE_PROJECTS` to holder type `anyone`/`group:anonymous` | HIGH |
| `jira.project.public` | project `isPrivate == false` where it should be restricted | MEDIUM (contextual) |
| `jira.perm.admin_broad` | `ADMINISTER`/`ADMINISTER_PROJECTS` granted to a broad group (e.g. all logged-in users) | HIGH |
| `jira.share.public_filter` | a filter/dashboard sharePermission type is `global`/`authenticated`/`public` | MEDIUM |
| `jira.webhook.no_secret` | webhook has no secret / http url | MEDIUM |
| `jira.create_issue_anonymous` | `CREATE_ISSUES` granted to anyone | MEDIUM |
| `jira.org.mfa_unverified` | cannot confirm org-enforced 2FA via token | INFO (verify in admin) |

## 3. Remediation playbook (REM, capture rollback first)

| rule_id | Fix | Rollback |
|---|---|---|
| `jira.project.anonymous_browse` | remove the `anyone` holder from BROWSE_PROJECTS: `POST /rest/api/3/permissionscheme/{id}/permission` model edit (delete grant `DELETE /permissionscheme/{schemeId}/permission/{permId}`) | the deleted grant (holder + permission) |
| `jira.share.public_filter` | `PUT /rest/api/3/filter/{id}` with sharePermissions reduced to project/group | prior sharePermissions array |
| `jira.perm.admin_broad` | edit the scheme grant to a named admin group | prior grant holder |
| `jira.webhook.no_secret` | recreate webhook with secret / https | prior webhook def |

**Blast radius:** permission-scheme changes affect **every project** bound to
that scheme — enumerate bound projects before editing a shared scheme; prefer a
project-specific scheme. Public→private on a filter can break dashboards that
embed it.

## Findings sink (dual role)
With write (REM) creds, mitigated/open findings can be filed as issues in
`JIRA_PROJECT_KEY` (`POST /rest/api/3/issue`). Per the existing workflow:
**advance** issues through states, **never auto-close** them.
