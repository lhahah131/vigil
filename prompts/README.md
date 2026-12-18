# Prompt Guides for `vps-forensic-mcp`

This folder contains concise prompt templates to guide AI agents to call `vps-forensic-mcp` MCP tools with the proper phase order, role isolation, and guardrails.

| File | When to use |
|---|---|
| [single_model.md](./single_model.md) | A single AI model running sequentially (no subagents). |
| [manager.md](./manager.md) | Orchestrator / Manager when using multiple subagents. |
| [surgeons.md](./surgeons.md) | Role instructions for `log_surgeon`, `code_surgeon`, and `os_surgeon`. |

## General Rules (Mandatory)
- Always use the same `case_id` throughout the session.
- Never request or read raw logs/files in full; rely on `get_delta_findings` and `deep_inspect`.
- Respect guardrail errors (`TOOL_NOT_ALLOWED`, `BUDGET_EXCEEDED`, `INVALID_REF_FINDING`) and the `allowed_tools` list returned by the server.
- Never treat an `unavailable` external tool as a clean result; report it explicitly.
