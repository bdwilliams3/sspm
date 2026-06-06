# agents/ — the sspm reasoning layer

Four provider-agnostic subagents, one per pipeline phase. They orchestrate the
deterministic `core/` package and load per-provider knowledge from `skills/`.

```
  attack-surface-mapper  →  config-auditor  →  threat-modeler  →  remediator
  (inventory the estate)    (find bad config)  (chain exploits)   (patch + verify)
        RO token                RO / graph         graph only      REM token (apply)
        out/graph.json          out/findings.json  out/chains.json out/patches.json
```

## Division of labor
- **Deterministic (code, `core/`):** API I/O, normalization, patch apply +
  rollback. Reproducible and tested.
- **Agentic (these files):** orchestration, contextual triage, exploit-chain
  reasoning, remediation planning. The judgement calls.
- **Knowledge (`skills/`):** per-provider endpoints, rule catalogs, and
  remediation playbooks the agents load on demand.

## Safety model
- Phases 1–3 are strictly read-only and use **RO** tokens.
- Only the **remediator** touches write APIs, only with **REM** tokens, and
  only when `SSPM_PATCH_MODE=apply`. Default is `propose` (plan + diff, no change).
- Every applied change captures rollback state first.

## Using them
These are Claude Code subagent definitions. To make them discoverable by Claude
Code, symlink this dir into `.claude/agents/` (or run the orchestrator skill,
which invokes them in order). Run the full pipeline via the
`sspm-orchestrator` skill.
