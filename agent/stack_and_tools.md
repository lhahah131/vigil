# Technology Stack and Tools

## 1. External forensic tools

The Rust application may integrate these tools through adapters in `src/tools/`. They are optional capabilities; the application must report clearly when a tool is unavailable.

| Tool | Purpose |
|---|---|
| **UAC (Unix-like Artifacts Collector)** | A source of Linux server/VPS forensic archives. Extract archives safely with Rust; do not assume the UAC executable is available on the analysis host. |
| **YARA** | Scan files for configured signatures, including suspicious binaries, web shells, and scripts. |
| **The Sleuth Kit (TSK: `fls`, `icat`)** | Inspect filesystem metadata and recover deleted-file content where supported by the evidence. |
| **Volatility 3 (`vol`)** | Analyze VPS memory dumps for processes, network artifacts, and other memory-resident evidence. |

External tools must operate on evidence copies and must not modify source evidence. Resolve executable paths using configuration or platform-aware PATH lookup, including `.exe` on Windows. Do not treat a missing tool or failed scan as a clean result.

## 2. Rust libraries and crates

Use the following as the planned dependency set. Add a crate only when a concrete implementation need justifies it; avoid unnecessary or unstable dependencies.

| Category | Crates | Role |
|---|---|---|
| MCP and async runtime | `rmcp`, `tokio` | MCP server implementation and asynchronous tool execution. |
| CLI and terminal output | `clap`, `owo-colors`, `comfy-table` | CLI argument parsing, terminal colors, and readable tables. |
| Parsing and parallel processing | `rayon`, `regex` | Parallel processing of large logs and pattern-based folding. |
| Serialization and configuration | `serde`, `serde_json`, `toml` | Case state, MCP input/output contracts, and `config.toml`. |
| Evidence integrity and archives | `sha2`, `tar`, `flate2` | SHA-256 Chain of Custody records and safe UAC archive extraction. |
| Cross-platform support | `dirs`, `which` | Standard configuration directories and external binary discovery across Linux, macOS, and Windows. |

Use `#[serde(deny_unknown_fields)]` on state structs deserialized from external input, and keep semantic validation separate from deserialization. Use `std::path::Path` and `PathBuf` for filesystem paths.

## 3. Design patterns and security references

The following are patterns to adapt, not dependencies to copy. Keep the implementation native to this Rust project:

- **Role isolation:** Restrict the Manager to reviewing summarized findings and delegating raw evidence inspection to the Surgeons. Enforce this in tool authorization, not only in prompts. For example, the referenced `SANNIN_ROUTER_ONLY_ERROR` pattern illustrates a router-only role that cannot execute worker code.
- **Session deduplication:** Adapt the intent of an `[ALREADY_IN_CONTEXT]` marker in `delta_tracker.rs` so findings already delivered to the Manager are not repeatedly sent to the model.
- **Security taxonomies (optional):** MITRE ATT&CK, NIST, or D3FEND may be used for mapping findings when a supported use case exists. Review the terms and licenses of any external repositories or data before incorporating them; do not copy code or content without confirming its license and attribution requirements.

## 3. Reference Architectural Patterns (Adapted from `konoha`)

Apply the following orchestration discipline and token-efficiency patterns to the Rust design without copying its TypeScript/Node.js ecosystem:

* **Router-Only Role Isolation (`Manager`):** Similar to the `@sannin` pattern (`SANNIN_ROUTER_ONLY_ERROR`), the **Manager** role is prohibited from reading raw logs or executing exploration tools directly; its duties are strictly limited to delegating to the 3 Surgeons (`LogSurgeon`, `CodeSurgeon`, `OsSurgeon`) and performing final synthesis[cite: 2].
* **Session Deduplication (`Delta Tracker`):** Adapt the `[ALREADY_IN_CONTEXT]` concept by using the `seen_by_manager` flag and SHA-256 `fingerprint` in `case_state.json` so previously read findings are not re-sent to the LLM[cite: 2].
* **Bounded Output & Guardrails:** Limit the line count/payload size of every MCP tool response (never dump raw stdout into AI context) and enforce Human-in-the-Loop (Gates) in `MANUAL` mode[cite: 2].
* **Security Taxonomy References (Optional):** For future Linux attack-tactic mapping, you may reference open-source catalogs such as **Anthropic-Cybersecurity-Skills** (Apache-2.0: MITRE ATT&CK / NIST CSF / D3FEND) or **Claude-BugHunter**.

---

## 4. Build Execution Order (Build Phases)

1. **Phase 1 (Foundation & Vault):** Initialize `Cargo.toml`, `src/config.rs`, `src/core/case_vault.rs` (`CaseState` + SHA-256).
2. **Phase 2 (State Machine & Guardrails):** `src/core/state_machine.rs` + `src/interface/guardrails.rs` (phase enforcement, tool budget, and Zip-Slip protection).
3. **Phase 3 (Core Tools & Compressor):** `src/tools/native_logs.rs` (`rayon`), `src/tools/native_persist.rs`, `src/tools/wrap_yara.rs`, `src/core/compressor.rs`, and `src/core/delta_tracker.rs`.
4. **Phase 4 (MCP Server, Mesh Test & Orchestrator):** `src/interface/mcp_server.rs`, `src/agents/mesh_test.rs`, `src/interface/cli_shell.rs`, and advanced wrappers (`wrap_tsk.rs`, `wrap_vol.rs`).