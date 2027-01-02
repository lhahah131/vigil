# `vigil watch` — Security Hardening & Day-2 Operations (Stage 7)

Practitioner security runbook for **Device 3 (Disposable Sandbox)**, credential isolation, and Day-2 operations across the 3-device `vigil watch` deployment (`docs/watch_architecture.md`).

> **Scope & Guardrails (`agent/rulefile.md`):**
> - **Zero Web UI:** DFIR (`shell`, `mcp-server`) and Device 1/2/3 remain strictly terminal/headless with zero built-in Web UI. Users who want a custom UI can build on top of the stable JSON/TOML/MCP contracts.
> - **Zero New Cargo Dependencies:** Only `Cargo.toml` dependencies (`chrono`, `clap`, `dirs`, `flate2`, `serde`, `serde_json`, `sha2`, `tar`, `tempfile`, `toml`) and Rust `std` are permitted.
> - **Fail-Safe Default:** Missing or unactivated `policy_contract.toml` (`enabled = false`) forces `observe_only`; `delete_files` is permanently locked to `false`.

---

## 1. Anti-VM, Anti-Sandbox & Isolation Warnings (Device 3)

Malware quarantined to **Device 3** from production hosts (**Device 1**) frequently contains anti-analysis and lateral-propagation logic. Treat every quarantined payload as hostile active code.

### 1.1 Threat Risks
- **VM / Sandbox Fingerprinting & Evasion:** Samples commonly probe DMI/SMBIOS strings, MAC OUIs, CPUID hypervisor bits, uptime, disk size, or debugger/ptrace artifacts and go dormant or alter control flow when virtualized.
- **Time-Bomb & Delayed Execution:** Payloads may `sleep()` or schedule delayed beacons/cron triggers beyond short dynamic-analysis windows to appear benign until post-triage.
- **Physical Victim Host Lateral Risk:** Using a physical machine instead of an ephemeral VM eliminates hypervisor-detection cues, **but creates severe lateral/persistence risk** (firmware/UEFI implants, NIC/BMC pivoting, or persistent disk tampering) if network segmentation or re-imaging fails.

### 1.2 Mandatory Device 3 Network & Channel Isolation
Device 3 MUST enforce strict physical/VLAN isolation:
1. **Zero Internet & Zero Production Reachability:** No default route to the internet, no DNS recursion to public resolvers, no route back to Device 1, and no access to Device 2 inference/DFIR stores.
2. **Zero MCP & Zero External AI APIs:** Device 3 MUST run **local offline tooling/AI only** (`127.0.0.1`). Never mount MCP servers, cloud LLM keys, or production Telegram/SOC tokens inside Device 3.
3. **Split Unidirectional Transport Channels:**
   - **Ingress (`device3_payload_url`, write-only):** Accepts quarantined payloads strictly as non-executable files (`0600`, no `+x` bit). Receiver endpoint MUST NOT invoke shells (`sh -c`, `bash -c`) or auto-execute payloads.
   - **Egress (`device3_ack_url`, 64-byte SHA-256 ACK only):** Returns **strictly 64 lowercase ASCII hex bytes (`[0-9a-f]{64}`)** matching the received payload's `SHA-256`. Any response with length `!= 64`, uppercase hex, whitespace/newlines, or non-hex bytes is rejected and severed immediately by Rust before source unlinking (`pending -> stable -> transferred -> verified_sha256 -> unlinked_source`).

---

## 2. Canary / Decoy Credentials Policy

Samples inspected in Device 3 routinely hunt for `.env`, SSH keys, cloud metadata tokens, database DSNs, and API credentials.

### 2.1 Device 3 Decoy & Tripwire Rules
- **Realistic Format, Zero Privilege:** Populate Device 3 decoy locations (e.g., `.env`, `~/.ssh/`, `~/.aws/credentials`, mock DB config) **exclusively with synthetic canary credentials** that match real token/key syntax but carry **zero access** to production, staging, or management infrastructure.
- **Tripwire Monitoring:** Bind every canary identifier to local/out-of-band tripwire monitoring (mock listener or canary-token alert) so any read, exfiltration attempt, or authentication probe inside Device 3 is logged immediately as high-confidence malicious behavior.
- **Dedicated Sandbox Canaries:** Never reuse canary values across incidents or across Device 1/2/3.

### 2.2 Zero-Credential Policy Across Config, Logs, Prompts & State
- **Configuration Files (`watch_config.toml`, `policy_contract.toml`, examples):** Store **environment variable names only** (e.g., `ingest_key_env = "VIGIL_INGEST_KEY"`, `contain_key_env = "VIGIL_CONTAIN_KEY"`, `api_key_env = "VIGIL_AI_API_KEY"`, `telegram_bot_token_env = "VIGIL_TELEGRAM_BOT_TOKEN"`, `soc_webhook_token_env = "VIGIL_SOC_WEBHOOK_TOKEN"`). Never store raw secrets, passwords, private keys, or bearer tokens in TOML/JSON files.
- **Prompts, Alerts, Logs & State:**
  - Device 1 MUST run `redact_after_decode` (Base64/Base32/Hex/XOR bounded decode -> `<REDACTED>`) **before** wrapping payloads in `<untrusted_evidence>...</untrusted_evidence>` and before transmission to Device 2.
  - AI anomaly reasons, FD holders, audit logs (`ContainmentAuditEntry`), DFIR hand-offs (`DfirHandoffBundle`), and expiry trackers (`ExpiringAsset`) MUST pass through `redact_secrets` and hold asset/env identifiers only — never secret values.
  - All deserialized external structs MUST enforce `#[serde(deny_unknown_fields)]` plus explicit semantic validation.

---

## 3. Device 3 Rollback & Re-Image Procedure (Mandatory Order)

Device 3 is **single-use / disposable**. Never analyze a second sample or return Device 3 to ready state without a full rollback/re-image, and **never wipe Device 3 before evidence preservation on Device 2 is verified**.

Execute in this exact sequence:

1. **Halt Sample Execution & Freeze Ingress:**
   - Stop active sandbox processes/timers on Device 3 and pause `device3_payload_url` ingress so no new payload lands mid-collection.
2. **Pull & Verify Artifacts into Device 2 Immutable Archive (MANDATORY BEFORE WIPE):**
   - Transfer the analysis report, volatile captures, syscall/network traces, and quarantined payload from Device 3 to Device 2's append-only / immutable evidence archive.
   - Compute `SHA-256` on Device 2 and verify exact match against the expected `SHA-256` recorded during transfer and `CaseState` / Chain of Custody manifest.
   - **Abort gate:** If `SHA-256` verification fails or any required artifact is missing, **DO NOT wipe Device 3**; re-pull or acquire offline via read-only USB first.
3. **Wipe & Re-Image Device 3 from Clean Golden Image:**
   - Once Device 2 archive integrity (`SHA-256`) is confirmed and logged with UTC timestamp, tear down the Device 3 VM snapshot or wipe/re-image the physical host from a known-good, signed, offline **golden image** (`0600` ingress receiver, local offline AI only, zero MCP, zero internet).
   - For physical Device 3 hosts, verify BIOS/UEFI/BMC integrity and clear ephemeral scratch disks prior to restoring the golden image.
4. **Revoke & Rotate Session Canaries and Ephemeral Keys:**
   - Mark all canary credentials deployed in the terminated Device 3 session as burned/revoked, deploy fresh per-session canaries on the new image, and rotate any session-scoped transport material before re-enabling ingress.

---

## 4. Day-2 Operations & Guardrails Summary

| Control | Operational Cadence / Rule | Enforcement Reference |
|---|---|---|
| **Credential & Cert Expiry Warnings** | Track mTLS certs, WireGuard keys, Telegram bot token, AI API token, and SOC webhook token by `asset_id` + UTC expiry (`Z`); emit warnings at **`H-30`**, **`H-14`**, and **`H-3`** (and `Expired` at `<= 0s`). Rotate before `H-3` escalates. | `watch_config.example.toml` (`cert_expiry_warn_days = [30, 14, 3]`), `watch_alert::check_expiry_warnings` |
| **Weekly Alert-Path Ping Check** | Run a weekly end-to-end test ping across Tier 2 **dual-delivery** paths (`TelegramGroup` + `OncallDm` DND-bypass + `fallback_oncall_recipients` + `SocWebhook`) and verify `ACK / Claim` round-trip and `healthcheck_url` reachability. | `watch_alert::route_notification`, `AlertAckState` |
| **Key & Blast-Radius Separation** | Keep `ingest_key` (D1 -> D2 append-only events) separate from `contain_key` (D2 -> D1 signed allowlist commands, `60s` TTL, anti-replay nonce). Device 1 `policy_contract.toml` enforces `protected`, `allowlist_infra`, `egress_high_risk`, `overlay2` alert-only, and circuit breakers (`5` quarantine / `3` pause / `10` IP blocks per `10m`). | `policy_contract.example.toml`, `watch_contain::evaluate_containment` |
| **Repository & UI Guardrails** | Zero Web UI (`vigil ui` excluded per `agent/rulefile.md`), zero new Cargo dependencies (`Cargo.toml` / `Cargo.lock` unchanged), strict `#[serde(deny_unknown_fields)]`, zero credentials in config/logs/state/prompts. | `agent/rulefile.md`, `Cargo.toml`, `docs/watch_architecture.md` |
