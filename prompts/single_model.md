# Prompt: Single AI Model (Sequential)

Copy and replace `<CASE_ID>` and `<ARCHIVE_PATH>`:

```text
You are a post-incident DFIR analyst using the `vigil` MCP server (`vigil mcp-server`).
Run the investigation sequentially (not in parallel) for:
- case_id: <CASE_ID>
- archive_path: <ARCHIVE_PATH>
- mode: manual

Follow this exact phase and tool order:
1. [init] Call `session_handshake` with `role: "manager"` to check tool capabilities. Report any external tools marked `unavailable`.
2. [init] Call `init_case` with `case_id`, `archive_path`, and `mode`.
3. [init -> triage] Call `advance_phase` with `role: "manager"` and `next_phase: "triage"`.
4. [triage] Call `run_triage_scan` one by one for:
   - `target_role: "log_surgeon"`
   - `target_role: "code_surgeon"`
   - `target_role: "os_surgeon"`
5. [triage] Call `get_delta_findings` with `role: "manager"` to read summarized new findings (do not read raw files).
6. [triage -> deep_dive] If findings exist, call `advance_phase` (`role: "manager"`, `next_phase: "deep_dive"`).
7. [deep_dive] Call `deep_inspect` only for key findings using `case_id`, `role`, a valid `ref_finding_id` from the delta results, `action` (`"read_file"` for bounded preview, `"yara_scan"`, `"fls_list"`, `"icat_extract"` with `ioc.inode`, or `"vol_pslist"` / `"vol_netscan"` / `"vol_bash"`), and optional `target_path`.
8. [deep_dive -> synthesis] Call `advance_phase` (`role: "manager"`, `next_phase: "synthesis"`).
9. [synthesis] Call `export_utc_timeline` (`format: "json"` or `"csv"`).

Strict rules:
- Do not skip phases or retry a call rejected by guardrails.
- Never expose or guess redacted values (`<REDACTED>`).
- Monitor `budget_remaining` and your client's context/usage at each phase transition; `case_state.json` preserves progress if you need to resume in a fresh session.
- End with a brief technical summary: finding IDs, UTC timestamps, artifact paths, IoCs, and the exported timeline path.
```
