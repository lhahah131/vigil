# `vps-forensic-mcp` Project Architecture

## Goal

A post-incident DFIR application written in Rust for read-only analysis of Linux server/VPS evidence. The product provides a passive MCP server and an interactive CLI/TUI orchestrator (`auto`/`manual`), with no Web UI. See [rulefile.md](./rulefile.md) and [secemajson.md](./secemajson.md) for guardrails and data contracts.

## Suggested module layout

```text
src/
  main.rs
  lib.rs
  interface/
    cli.rs                 # clap: config loading and init-case command
    tui.rs                 # optional terminal UI; no web server
    mcp_server.rs          # MCP tool registration and contracts
    guardrails.rs          # tool/role/phase/budget validation
  core/
    case_state.rs          # state models and domain validation
    case_vault.rs          # load/save state and case directories
    init_case.rs           # authorized hash/extract/manifest/save workflow
    state_machine.rs       # phase transitions and tool allowlist
    evidence.rs            # manifest, hashing, Chain of Custody
    archive.rs             # safe tar/gzip extraction
    findings.rs            # fingerprints, deduplication, delta tracker
    config.rs              # config.toml and configuration locations
    errors.rs              # structured domain errors
  agents/
    manager.rs             # coordination, correlation, synthesis
    log_surgeon.rs         # log analysis
    code_surgeon.rs        # file/code analysis
    os_surgeon.rs          # OS artifact analysis
    mesh.rs                # session_handshake and mesh_ping
  tools/
    capability.rs          # cross-platform external binary detection
    logs.rs                # log analysis tools/adapters
    persistence.rs         # persistence artifact checks
    code.rs                # code/file artifact checks
    volatility.rs          # optional Volatility adapter
    timeline.rs            # UTC timeline normalization/export
tests/
  state_machine.rs
  archive_safety.rs
  findings_delta.rs
```

Keep `core` independent of MCP and TUI transports. Both interfaces should call the same core services so neither mode can bypass guardrails or evidence-handling rules.

## Architecture flow

1. **Interface:** The CLI/TUI or MCP receives a request, validates its parameter shape, and forwards it to the application service.
2. **Guardrails:** Resolve the role and phase; `validate_tool_access` checks the allowlist, finding references, and budget before any side effects.
3. **Case/evidence core:** Validate paths and archives, calculate SHA-256, safely extract into a separate workspace, and record the manifest and Chain of Custody.
4. **Tools:** Run native Rust checks or available external binary adapters. Report missing capabilities explicitly; do not turn them into negative findings.
5. **Findings:** Normalize findings, fingerprint them for deduplication, record UTC timestamps/IoCs, and expose deltas not yet seen by the Manager.
6. **Manager:** Correlate results from the three Surgeons, decide whether transition prerequisites are met, and prepare the technical synthesis.

## State machine

| Phase | Purpose | Advancement criteria |
|---|---|---|
| `init` | Handshake, mesh, case initialization, and evidence validation/hashing/extraction | Manifest is valid, SHA-256 is recorded, and safe extraction is complete |
| `triage` | Initial checks of logs, persistence, and files | Initial scan is complete and findings/summary are stored |
| `deep_dive` | Detailed evidence inspection anchored to `ref_finding_id` | Manager marks the investigation sufficient, or the budget reaches the operational threshold |
| `synthesis` | Correlation and final output from compressed findings | Terminal phase; do not return to exploration without starting a new case |

Maintain the phase-specific tool list as an explicit allowlist in one place. Make each transition atomic: validate prerequisites first, then persist the state change.

## Planned Cargo dependencies

Choose compatible versions during implementation and avoid unnecessary dependencies.

- MCP/runtime: `rmcp`, `tokio`
- Parallel processing: `rayon` (only for safely parallelizable CPU-bound work)
- Models, serialization, and configuration: `serde`, `serde_json`, `toml`
- Hashing: `sha2`
- CLI: `clap`
- Archives: `tar`, `flate2`
- Binary discovery: `which`
- User directories: choose either `dirs` or `directories` (`dirs` is used for the current config loader)
- Error handling/diagnostics may use a project-selected crate; errors must remain explicit and structured.

## Platform compatibility

Target analysis hosts: Linux, macOS, and Windows. Use `PathBuf`/`Path`, configuration directories from `dirs`/`directories`, and Rust-based tar/gzip extraction. The binary resolver must account for platform-specific executable names and `.exe`; external adapters are optional, and their capabilities should be checked during the handshake or before use. Do not rely on shell-specific paths or external archive extraction executables.

## Implementation stages

1. **State and evidence foundation:** crate layout, strict Serde models, configuration, case vault, SHA-256, manifest, safe extraction, and traversal/Zip-Slip tests. `init_case` ties authorization, source hashing, extraction, manifest registration, and state persistence together.
2. **Guardrails and state machine:** phase/role/tool allowlists, budget, atomic transitions, error format, and rejection tests.
3. **Tools and findings:** capability detection, triage/deep-dive adapters, fingerprints, deduplication, delta tracker, and Chain of Custody.
4. **Interface and orchestration:** MCP tools, CLI/TUI auto/manual modes, handshake/mesh, Manager and Surgeons, standard JSON output, integration, and cross-platform validation. The initial CLI exposes `init-case` and connects `AppConfig` to case initialization.

Implement and validate each stage before moving to the next. Do not assume external tools are available in CI or on users' systems; use isolated tests and mock adapters for binary-dependent paths.
