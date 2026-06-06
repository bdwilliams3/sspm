---
name: sspm-orchestrator
description: Run the full SaaS/IaaS security-posture pipeline end to end — inventory the attack surface, audit for vulnerable config, threat-model exploit chains, and propose or apply remediations across the providers configured in .suite (GitHub, Cloudflare, Jira). Use when the user asks to run a posture scan, assess their security posture, or "run the harness".
---

# sspm orchestrator

Drives the four-phase pipeline. Each phase is a subagent in `agents/`; the
deterministic work lives in `core/`; per-provider knowledge lives in the other
skills here.

## Pipeline

| Phase | Agent | Token | Output |
|-------|-------|-------|--------|
| 1. Inventory / attack surface | `attack-surface-mapper` | RO | `out/graph.json` |
| 2. Vulnerable-config findings | `config-auditor` | RO | `out/findings.json` |
| 3. Threat model / exploit chains | `threat-modeler` | — | `out/chains.json` |
| 4. Remediation | `remediator` | REM (apply only) | `out/patches.json` |

## How to run

1. **Load config.** Parse `.suite` (`core.config.load_suite`). Determine active
   providers (those with an RO token). Read `SSPM_PATCH_MODE` (default `propose`).
2. **Phase 1 — map.** Invoke `attack-surface-mapper`. Confirm `out/graph.json`
   exists and report the public assets + trust edges.
3. **Phase 2 — audit.** Invoke `config-auditor`, loading each active provider's
   posture skill. Report findings by severity.
4. **Phase 3 — threat model.** Invoke `threat-modeler`. Report ranked exploit
   chains.
5. **Phase 4 — remediate.** Invoke `remediator`.
   - `propose`: present patch plans + diffs, then STOP for approval.
   - `apply`: apply with REM tokens, verify, re-audit, record rollback.

## Safety
- Phases 1–3 never write. Only phase 4 in `apply` mode mutates accounts.
- Default to `propose`. Require explicit user approval before any write.
- Secrets stay in `.suite`; never echo raw tokens into artifacts or chat.

## Output layout
```
out/
  graph.json        assets + relationships (attack surface)
  findings.json     vulnerable configs
  chains.json       exploit chains (threat model)
  patches.json      remediation plans / applied changes + rollback
```
`out/` is git-ignored.

## Adding a provider
Build a connector (`core/connectors/<provider>.py`, subclass `Connector`,
`@register`) and a posture skill (`skills/<provider>-posture/`). The agents and
this orchestrator need no changes.
