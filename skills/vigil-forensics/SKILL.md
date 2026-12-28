---
name: vigil-forensics
description: Post-incident Linux VPS DFIR investigation skill powered by the `vigil` MCP server (`vigil mcp-server`). Trigger when analyzing Linux server/VPS evidence (`.tar`, `.tar.gz`, `.tgz`, UAC archives, single log/script/dump files, or folders), hunting attack patterns (Red Team entry vectors, SSH brute-force, webshells, persistence), verifying findings via deep system dissection, or exporting UTC forensic timelines.
---

# `vigil-forensics` — Linux VPS DFIR Skill

Use the `vigil` MCP server (`vigil mcp-server`, package `vps-forensic-mcp`) for read-only, guardrail-enforced DFIR investigations on Linux VPS evidence archives.

## Prerequisites & Setup
- **MCP Registration:** Ensure `vigil` (or `vigil-wsl` / `vigil-native` from `mcp.example.json`) is configured in your MCP client config and running `vigil mcp-server`.
- **Flat Tool Status Check:** Run `bash scripts/install-tools.sh` (status-only with no arguments), `vigil capabilities`, `session_handshake` (`role: "manager"`), or `install_tool` (with `tool` omitted or `"status"`) to view flat per-tool status (`[OK]` / `[MISSING]` for `yara`, `fls`, `icat`, `vol`, `strings`, `objdump`, `r2`, `binwalk`, `tesseract`, `pdftotext`, `tshark`, `sqlite3` — no rigid grouping/profiles).
- **Archive Paths:** Pass host-native paths (on WSL, use `/mnt/<drive>/...`, e.g., `/mnt/d/cases/vps.tar.gz`).

## Evidence-First Tool Selection & Fallback Policy
1. **Find evidence first:** Inspect files, logs, magic bytes, and triage findings using built-in bounded reads before invoking heavy external tools.
2. **Form a hypothesis, then pick ONE matching tool:** Only select an external tool after concrete evidence warrants it (e.g. log/text & plain `.sql` dumps use built-in readers/auto-decoders first; SQLite binary DB -> `sqlite3`; `.pcap`/`.pcapng`/`.cap` -> `tshark`; `.php`/webshell -> `yara`; disk image -> `fls`/`icat`; RAM dump -> `vol`; ELF/PE IoCs -> `strings`, light disassembly -> `objdump`, deep RE/decompile -> `r2`; embedded blob -> `binwalk`; image OCR -> `tesseract`; PDF text -> `pdftotext`).
3. **Install selectively from the flat script catalog FIRST:** If the needed tool is `[MISSING]`, call MCP `install_tool` with that exact tool name (or run `bash scripts/install-tools.sh <tool>`) BEFORE writing any fallback script. Never install all tools blindly upfront.
4. **Web fallback only when stuck (in-memory only):** If the tool is absent from the catalog, installation fails, or you need extra evidence-hunting techniques, search the web and keep findings strictly inside the current chat context window (do NOT save them to disk/case vault and do NOT auto-execute downloaded scripts).
5. **Read-only script fallback when catalog tools are exhausted:** If built-in readers and catalog tools cannot decode custom binary/XOR/carving clues (e.g. `[EXFIL]`, `KEY=...`, `MMAP`, stripped ELF), write a short read-only analysis script (e.g. Python stdlib), show it to the operator for approval before executing, keep source archives untouched, and verify any resulting flag/IoC deterministically.

## On-Demand Loading (Save Context Window)
**Do NOT read all reference files upfront.** Load each file only when its phase begins:
- **During `triage` (pattern hunting):** read [patterns.md](./patterns.md).
- **During `deep_dive` (verification & system dissection):** read [references/deep_dissection.md](./references/deep_dissection.md).
- **During `synthesis` (final report):** read [references/report_template.md](./references/report_template.md).
- **Only if extra Red/Blue patterns are needed:** consult [references/external_skills.md](./references/external_skills.md).

## Operating Modes & Example Trigger
- **Single AI model (sequential):** Call `manager` tools for coordination and call `run_triage_scan` one by one for `log_surgeon`, `code_surgeon`, and `os_surgeon`.
- **Multi-subagent (parallel):** `manager` is router-only (never calls `run_triage_scan`); delegate `run_triage_scan` in parallel to `log_surgeon`, `code_surgeon`, and `os_surgeon` (using `prompts/surgeons.md`).
- **Example user prompt:**
  > Investigasi arsip `/mnt/d/evidence/vps-01.tar.gz` sebagai `case_id: INC-2026-01` menggunakan `vigil-forensics`, fokus pada initial access dan persistence, lalu ekspor timeline UTC ke JSON.

## MCP Tool Parameter Contract
Keep the same `case_id` across the entire session. `session_handshake` only needs to be called once by `manager` during `init` (optional for surgeons).

| Tool | Allowed Phase / Role | Exact Parameters |
|---|---|---|
| `session_handshake` | `init` (any role; `manager` once) | `role`, optional `case_id` |
| `install_tool` | Any phase (any role) | optional `tool` (omit/`"status"` for flat status check; or single name from `scripts/install-tools.sh`) |
| `mesh_ping` | `init` (any role) | `from_role`, `to_role`, optional `case_id` |
| `init_case` | `init` (`manager`) | `case_id`, `archive_path`, optional `mode` (`"auto"` \| `"manual"`) |
| `advance_phase` | `init`/`triage`/`deep_dive` (`manager`) | `case_id`, `role: "manager"`, `next_phase` (`"triage"` \| `"deep_dive"` \| `"synthesis"`) |
| `run_triage_scan` | `triage` (surgeons only) | `case_id`, `target_role` (`"log_surgeon"` \| `"code_surgeon"` \| `"os_surgeon"`), optional `subpath` |
| `deep_inspect` | `deep_dive` (surgeons only) | `case_id`, `role`, `ref_finding_id`, `action`, optional `target_path` |
| `get_delta_findings` | `triage`/`deep_dive`/`synthesis` (`manager`) | `case_id`, `role: "manager"`, optional `max_items` (default `25`) |
| `export_utc_timeline` | `synthesis` (`manager`) | `case_id`, `format` (`"json"` \| `"csv"`) |

### Valid `deep_inspect` `action` Values
If `target_path` is omitted, `vigil` falls back to `anchor.ioc.path` from `ref_finding_id`.

| `action` | Recommended Role | External Tool / Requirement |
|---|---|---|
| `"read_file"` *(or any fallback string)* | Any surgeon | Built-in bounded read (32 KB / 80 lines, secrets redacted) |
| `"yara_scan"` | `code_surgeon` | Requires `yara` + `rules/linux_webshell.yar` |
| `"fls_list"` | `os_surgeon` | Requires `fls` (The Sleuth Kit) |
| `"icat_extract"` | `os_surgeon` | Requires `icat` + anchor finding with `ioc.inode` |
| `"vol_pslist"` \| `"vol_netscan"` \| `"vol_bash"` | `os_surgeon` | Requires `vol` (Volatility 3) + memory dump `target_path` |
| `"strings"` \| `"objdump"` \| `"r2ghidra"` | `code_surgeon` / `os_surgeon` | Requires `strings` / `objdump` (`binutils`) / `r2` (`radare2`) |

## Investigation Workflow (Evidence -> Hypothesis -> Selective Tool -> Synthesis)
1. **`init` (Pre-check & Evidence Lock):**
   - Call `session_handshake` (`role: "manager"`). Record flat `[OK]` / `[MISSING]` tool status explicitly—never treat missing tools as clean results.
   - Call `init_case` to SHA-256 hash and ingest the archive, single file, or folder into the case workspace.
2. **`triage` (Pattern Hunting & Red-Team Entry Hypotheses):**
   - Call `advance_phase` -> `"triage"` (requires >= 1 evidence artifact).
   - Run `run_triage_scan` for `log_surgeon`, `code_surgeon`, and `os_surgeon`, then call `get_delta_findings` (`role: "manager"`).
   - Consult [patterns.md](./patterns.md) to form **Red Team hypotheses** on likely entry vulnerabilities.
3. **`deep_dive` (Pattern Verification & System Dissection):**
   - Call `advance_phase` -> `"deep_dive"` (requires >= 1 finding).
   - Consult [references/deep_dissection.md](./references/deep_dissection.md). Verify each hypothesis using `deep_inspect` anchored to a valid `ref_finding_id`.
   - If the single matching tool is `[MISSING]`, call `install_tool` for that specific tool; only if missing/failed, research alternatives in-memory via web lookup.
4. **`synthesis` (Correlation & Report):**
   - Call `advance_phase` -> `"synthesis"` (requires `manager` completed or tool budget >= 80%) and call `export_utc_timeline` (`format: "json"` or `"csv"`).
   - Format the final output using [references/report_template.md](./references/report_template.md).

## Guardrails, Error Handling & Budget Policy
- **Read-only evidence:** Never execute evidence payloads or modify host/source archives.
- **No raw dumps:** Rely on `get_delta_findings` and bounded `deep_inspect` previews; never guess `<REDACTED>` secrets.
- **Circuit breaker:** Stop retrying after **3 consecutive failures** of the same tool call and report the exact error to the operator.
- **Budget threshold:** Every response includes `budget_remaining`. Once tool budget usage reaches **>= 80%**, wrap up `deep_dive` and advance to `synthesis`.
- **Standard `error.code` recovery:**
  - `TOOL_NOT_ALLOWED`: Check `error.allowed_tools` and current `phase`/`role`; do not retry the same blocked call.
  - `BUDGET_EXCEEDED`: Stop further scans and report the remaining state/timeline limitation.
  - `TRANSITION_REJECTED`: Verify phase prerequisites (artifact ingested, >= 1 finding, or >= 80% budget).
  - `INVALID_PARAMS` / `INVALID_STATE`: Fix parameter names/types from the contract table above.
  - `AGENT_EXEC_ERROR`: Usually missing `ref_finding_id`, missing `target_path`/`ioc.inode`, or `[MISSING]` external tool—use `install_tool` for allowlisted catalog tools, fallback to `action: "read_file"` where applicable, or note web-researched alternatives in-memory only.
