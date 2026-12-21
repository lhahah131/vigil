# Prompt Guides for `vigil` (`vps-forensic-mcp`)

This folder contains concise prompt templates to guide AI agents to call the `vigil` MCP server (`vigil mcp-server`, package `vps-forensic-mcp`) with the proper phase order, role isolation, and guardrails.

| File | When to use |
|---|---|
| [single_model.md](./single_model.md) | A single AI model running sequentially (no subagents). |
| [manager.md](./manager.md) | Orchestrator / Manager when using multiple subagents. |
| [surgeons.md](./surgeons.md) | Role instructions for `log_surgeon`, `code_surgeon`, and `os_surgeon`. |
| [evidence_review.md](./evidence_review.md) | Evidence provenance, corroboration, and uncertainty. |
| [flag_verification.md](./flag_verification.md) | Verifying encoded/ OCR-derived flags without guessing. |
| [timeline_correlation.md](./timeline_correlation.md) | Sourced timelines and careful event correlation. |

In the interactive shell, use `/prompt list` to see optional investigation guides, `/prompt use <name>` to preview and confirm one, and `/prompt off` to disable it. Only the selected guide is added to model requests. Custom Markdown guides can be placed in `~/.config/vps-forensic-mcp/prompts/` (Linux/WSL); each file must have a `.md` extension and a simple filename such as `webshell-review.md`. Custom prompts are limited to 16 KiB.

## General Rules (Mandatory)
- Always use the same `case_id` throughout the session.
- Never request or read raw logs/files in full; rely on `get_delta_findings` and `deep_inspect`.
- Respect guardrail errors (`TOOL_NOT_ALLOWED`, `BUDGET_EXCEEDED`, `INVALID_STATE`, `TRANSITION_REJECTED`, `AGENT_EXEC_ERROR`) and the `allowed_tools` list returned by the server.
- Never treat an `unavailable` external tool, empty scan, or truncated output as a clean result; report it explicitly as a blind spot.
- Use consistent diagnostic labels across all reports:
  - `verdict`: `malicious` | `suspicious` | `benign` | `inconclusive`
  - `confidence`: `high` | `medium` | `low`
- Pair `manager.md` / `single_model.md` with [evidence_review.md](./evidence_review.md) and [timeline_correlation.md](./timeline_correlation.md) for general VPS incident response. Add [flag_verification.md](./flag_verification.md) only for CTF tasks.
