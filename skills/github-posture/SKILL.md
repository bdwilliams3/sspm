---
name: github-posture
description: GitHub attack-surface enumeration, vulnerable-config rule catalog, and remediation playbook for the sspm harness. Load this when inventorying, auditing, or remediating GitHub (org/user, repos, branch protection, Actions, secrets, webhooks, collaborators). Scope is GITHUB_ORG or GITHUB_USER; the token login (not the email) is the principal.
---

# GitHub posture

Base URL `GITHUB_API_URL` (default `https://api.github.com`), auth
`Authorization: Bearer <token>`, header `X-GitHub-Api-Version: 2022-11-28`.
Scope: `GITHUB_ORG` if set, else the token's own login (the auth test showed
login `bdwilliams3` — note `GITHUB_USER` in `.suite` is an email and is *not* a
valid scoping handle; use the login the token resolves to).

## 1. Attack-surface enumeration (RO)

| Asset kind | Endpoint | Key properties |
|---|---|---|
| `org` | `GET /orgs/{org}` | two_factor_requirement_enabled, default_repository_permission, members_can_create_public_repos |
| `repo` | `GET /orgs/{org}/repos` or `GET /user/repos` | full_name, visibility, default_branch, archived |
| `branch_protection` | `GET /repos/{o}/{r}/branches/{branch}/protection` | required_pull_request_reviews, enforce_admins, allow_force_pushes, required_status_checks |
| `actions_perms` | `GET /repos/{o}/{r}/actions/permissions` + `/workflow` | enabled, allowed_actions, default_workflow_permissions, can_approve_pull_request_reviews |
| `secret` | `GET /repos/{o}/{r}/actions/secrets` (metadata only) | name, updated_at |
| `webhook` | `GET /repos/{o}/{r}/hooks`, `GET /orgs/{org}/hooks` | config.url, config.insecure_ssl, has secret |
| `collaborator` | `GET /repos/{o}/{r}/collaborators?affiliation=outside` | login, permissions |
| `deploy_key` | `GET /repos/{o}/{r}/keys` | read_only, title |
| `secret_scanning` | `GET /repos/{o}/{r}` → security_and_analysis | secret_scanning.status |

**Exposure:** public repos → `public`; webhooks with external URLs → `public`
egress; org/branch settings → `private` config. **Relationships:** `org
--owns--> repo`, `deploy_key --grants--> repo`, `collaborator --grants-->
repo`, `webhook --exposes--> repo events`.

## 2. Vulnerable-config rules

| rule_id | Condition | Severity |
|---|---|---|
| `gh.org.2fa_not_required` | org `two_factor_requirement_enabled` == false | HIGH |
| `gh.org.default_perm_broad` | org `default_repository_permission` in {write, admin} | MEDIUM |
| `gh.repo.unexpected_public` | repo `visibility == public` (flag for review) | INFO/contextual |
| `gh.branch.no_protection` | default branch has no protection object | HIGH |
| `gh.branch.reviews_zero` | `required_pull_request_reviews` missing or count 0 | HIGH |
| `gh.branch.admins_not_enforced` | `enforce_admins.enabled` == false | MEDIUM |
| `gh.branch.force_push_allowed` | `allow_force_pushes.enabled` == true | MEDIUM |
| `gh.actions.token_write_default` | `default_workflow_permissions` == write | MEDIUM |
| `gh.actions.can_approve_prs` | `can_approve_pull_request_reviews` == true | HIGH |
| `gh.actions.allow_unverified` | `allowed_actions` == all | LOW |
| `gh.secret_scanning.disabled` | `secret_scanning.status` != enabled | MEDIUM |
| `gh.webhook.insecure` | webhook `config.url` is http or `insecure_ssl == 1` or no secret | MEDIUM |
| `gh.collab.outside_admin` | outside collaborator with admin permission | HIGH |
| `gh.deploy_key.writable` | deploy key `read_only == false` | MEDIUM |

## 3. Remediation playbook (REM, capture rollback first)

| rule_id | Fix | Rollback |
|---|---|---|
| `gh.branch.no_protection` / `reviews_zero` | `PUT /repos/{o}/{r}/branches/{b}/protection` with required reviews ≥1, status checks, `enforce_admins` | prior protection object (or "none") |
| `gh.branch.force_push_allowed` | same PUT with `allow_force_pushes:false` | prior value |
| `gh.actions.token_write_default` | `PUT /repos/{o}/{r}/actions/permissions/workflow {"default_workflow_permissions":"read"}` | prior value |
| `gh.actions.can_approve_prs` | same PUT with `can_approve_pull_request_reviews:false` | prior value |
| `gh.secret_scanning.disabled` | `PATCH /repos/{o}/{r}` `security_and_analysis.secret_scanning.status=enabled` | prior status |
| `gh.org.2fa_not_required` | `PATCH /orgs/{org} {"two_factor_requirement_enabled":true}` — **high blast radius**, propose only | prior value |
| `gh.webhook.insecure` | `PATCH .../hooks/{id}` set https url + secret | prior config |

**Blast radius:** enforcing org 2FA can remove non-compliant members — never
auto-apply; always propose. Branch protection can block in-flight workflows —
note required status check names so you don't deadlock merges.
