---
name: vigil-forensics
description: Post-incident Linux VPS DFIR investigation skill powered by the `vigil` MCP server (`vigil mcp-server`). Trigger when analyzing Linux server/VPS evidence archives (`.tar`, `.tar.gz`, `.tgz`, UAC collections), hunting attack patterns (Red Team entry vectors, SSH brute-force, webshells, persistence), verifying findings via deep system dissection, or exporting UTC forensic timelines.
---

# `vigil-forensics` — Linux VPS DFIR Skill

Use the `vigil` MCP server (`vigil mcp-server`) for read-only, guardrail-enforced DFIR investigations on Linux VPS evidence archives.

## On-Demand Loading (Save Context Window)
**Do NOT read all reference files upfront.** Load each file only when its phase begins:
- **During `triage` (pattern hunting):** read [patterns.md](./patterns.md).
- **During `deep_dive` (verification & system dissection):** read [references/deep_dissection.md](./references/deep_dissection.md).
- **During `synthesis` (final report):** read [references/report_template.md](./references/report_template.md).
- **Only if extra Red/Blue patterns are needed:** consult [references/external_skills.md](./references/external_skills.md).

## Operating Modes
- **Single AI model (sequential):** Call `manager` tools for coordination and call `run_triage_scan` one by one for `log_surgeon`, `code_surgeon`, and `os_surgeon`.
- **Multi-subagent (parallel):** `manager` is router-only (never calls `run_triage_scan`); delegate `run_triage_scan` in parallel to `log_surgeon`, `code_surgeon`, and `os_surgeon`.

## MCP Tool Parameter Contract
Keep the same `case_id` across the entire session:

| Tool | Allowed Phase | Exact Parameters |
|---|---|---|
| `session_handshake` | `init` | `role`, optional `case_id` |
| `mesh_ping` | `init` | `from_role`, `to_role`, optional `case_id` |
| `init_case` | `init` | `case_id`, `archive_path`, optional `mode` (`"auto"` \| `"manual"`) |
| `advance_phase` | `init`/`triage`/`deep_dive` | `case_id`, `role: "manager"`, `next_phase` (`"triage"` \| `"deep_dive"` \| `"synthesis"`) |
| `run_triage_scan` | `triage` | `case_id`, `target_role` (`"log_surgeon"` \| `"code_surgeon"` \| `"os_surgeon"`), optional `subpath` |
| `deep_inspect` | `deep_dive` | `case_id`, `role`, `ref_finding_id`, `action`, optional `target_path` |
| `get_delta_findings` | `triage`/`deep_dive`/`synthesis` | `case_id`, `role: "manager"`, optional `max_items` |
| `export_utc_timeline` | `synthesis` | `case_id`, `format` (`"json"` \| `"csv"`) |

## Investigation Workflow (Pattern -> Verification -> Dissection -> Synthesis)
1. **`init` (Pre-check & Evidence Lock):**
   - Call `session_handshake` (`role: "manager"`). Record any `unavailable` external tools (`yara`, `fls`, `icat`, `vol`) explicitly—never treat missing tools as clean results.
   - Call `init_case` to SHA-256 hash and safely extract the `.tar`/`.tar.gz`/`.tgz` archive (if running via WSL, pass `/mnt/...` paths).
2. **`triage` (Pattern Hunting & Red-Team Entry Hypotheses):**
   - Call `advance_phase` -> `"triage"`.
   - Run `run_triage_scan` for `log_surgeon`, `code_surgeon`, and `os_surgeon`, then call `get_delta_findings` (`role: "manager"`).
   - Consult [patterns.md](./patterns.md) to form **Red Team hypotheses** on likely entry vulnerabilities (e.g., weak SSH auth, exposed web app/RCE, misconfigured sudo/cron).
3. **`deep_dive` (Pattern Verification & System Dissection):**
   - Call `advance_phase` -> `"deep_dive"`.
   - Consult [references/deep_dissection.md](./references/deep_dissection.md). Verify each hypothesis using `deep_inspect` anchored to a valid `ref_finding_id`—dissect only relevant logs, scripts, and persistence entries to confirm or falsify the attack path.
4. **`synthesis` (Correlation & Report):**
   - Call `advance_phase` -> `"synthesis"` and call `export_utc_timeline` (`format: "json"` or `"csv"`).
   - Format the final output using [references/report_template.md](./references/report_template.md).

## Guardrails, Circuit Breaker & Budget Policy
- **Read-only evidence:** Never execute evidence payloads or modify host/source archives.
- **No raw dumps:** Rely on `get_delta_findings` and bounded `deep_inspect` previews; never guess `<REDACTED>` secrets.
- **Circuit breaker:** Stop retrying after **3 consecutive failures** of the same tool call and report the exact error to the operator.
- **Budget threshold:** Monitor `budget_remaining` and client context/usage at every phase transition. Once tool budget usage reaches **>= 80%**, wrap up `deep_dive` and advance to `synthesis` so the timeline can still be exported cleanly.
