# `vigil watch` — Architecture & Contracts (Stage 1)

Minimal specification for the 24/7 pre-incident sensor (`vigil watch`) complementing post-incident **Vigil DFIR** (`vigil` / `vigil mcp-server`) in one Rust binary.

> **Rule alignment (`agent/rulefile.md`, `agent/role.md`):**
> - Zero credentials in config/logs/state (env-var names only).
> - All external structs MUST use `#[serde(deny_unknown_fields)]` + semantic validation.
> - Rust `.rs` files later: target ≤ 500 lines, hard ceiling 600 lines; functions ≤ 60–100 lines.
> - **Zero Web UI:** DFIR (`shell`, `mcp-server`) and Device 1 sensor (`watch`) remain strictly terminal/headless with zero built-in Web UI. Users who want a custom UI can build on top of the stable JSON/TOML/MCP contracts.

## 1. Three-Device Separation

| Device | Role | Runs AI? | Key Rules |
|---|---|---|---|
| **Device 1** | Production VPS / Linux host (`vigil watch`, `mode = "sensor"` or `"agentless"`) | No (0 token) | Read-only sensor, redacts `<REDACTED>` *after* bounded auto-decode, pushes append-only JSON one-way over private net (WireGuard / VPN / mTLS). Local `policy_contract.toml` is final authority. |
| **Device 2** | Dedicated AI & Analysis host | Yes (local Ollama/vLLM or API) | Source of truth for `baseline`, `threat_memory`, alerting, and **Vigil DFIR**. No public port, no free shell. |
| **Device 3** | Disposable Sandbox / Victim host | Local offline only | Isolated network, no internet/MCP. Two separate channels: write-only payload (`0600`, no `+x`) and ACK (strictly **64 lowercase hex bytes** SHA-256). |

*Air-gapped option:* carry single `vigil` binary via USB for read-only acquisition, analyze offline on Device 2.

## 2. Trust & Key Separation

- `ingest_key`: Device 1 → Device 2 events/heartbeat only.
- `contain_key`: Device 2 → Device 1 signed allowlisted commands only, short TTL (`60s`), anti-replay nonce.
- Expiry warnings tracked automatically at **H-30 / H-14 / H-3** for mTLS certs, WireGuard keys, and Telegram/API/SOC tokens.

## 3. Event JSON Contract (Device 1 → Device 2)

```json
{
  "schema_version": 1,
  "device_id": "vps-prod-01",
  "seq_id": 42,
  "timestamp_utc": "2027-01-01T14:30:00Z",
  "tier": "tier_1",
  "kind": "file_ingress",
  "signals": ["double_ext", "non_os_pkg", "outbound_unknown"],
  "metadata": {
    "path": "/var/www/uploads/img.jpg.php",
    "inode": 123456,
    "nlink": 1,
    "uid": 33,
    "gid": 33,
    "mode": "0644",
    "sha256": "<64-hex>",
    "macb_utc": ["...", "...", "...", "..."],
    "holders_fd": []
  },
  "payload_redacted": "<REDACTED>"
}
```

- Timestamps: RFC 3339 UTC (`Z`), NTP/chrony synced across Devices 1–3.
- `seq_id`: monotonic per `device_id` to detect dropped/wiped events.
- `tier`: `tier_0` (fold, 0 token) | `tier_1` (single-shot AI JSON) | `tier_2` (breach hand-off → DFIR).
- All event payloads MUST be wrapped in `<untrusted_evidence>...</untrusted_evidence>` before entering any LLM prompt.

## 4. `threat_memory` Contract (Device 2 Only)

- Fields per entry: `fingerprint` (SHA-256), `kind`, `hit_count`, `first_seen_utc`, `last_seen_utc`, `ttl_secs`, `decision` (`allowlisted_hash | snoozed | confirmed_threat | observed`).
- Bounded size + TTL decay; updated via Telegram/SOC feedback (`Allowlist Hash`, `Snooze`, `Confirm Threat`).

## 5. Sensors & Detection Scope

- **Network:** `/proc/net/tcp`, `tcp6`, `udp`, `udp6`, `unix` + firewall closed-port hits.
- **Files:** `inotify`/`fanotify` + polling fallback for short-lived `create → exec → unlink`.
- **Uploads (OS-level):** double extension, magic bytes vs extension, EXIF/trailing payload after `IEND`/`FF D9`, bounded auto-decode (Base64/Base32/Hex/XOR) → redact `<REDACTED>` → YARA.
- **SSRF / SQLi side effects:** web process egress to `169.254.169.254`, `127.0.0.1`, internal DB/Redis ports, or unknown IPs; SQLi log anomalies + unexpected disk writes.
- **Containers (`overlay2`):** v1 is **detect & alert only**; never `quarantine_move` inside `overlay2`.
- **Out of scope (v1):** app-level logic bugs (`HTTP 200 OK` SQLi/IDOR), managed DB audit logs, Cloud IAM.

## 6. Containment, Quarantine Move & Circuit Breaker

- **Fail-safe default:** if `policy_contract.toml` is missing/unactivated, run `observe_only`.
- **Service classes:**
  - `protected`: hard-blocked in Rust (no `SIGSTOP`/stop/restart/move ever).
  - `egress_high_risk`: freeze/block offending destination egress only; keep app alive.
  - `non_critical` / `foreign`: eligible for reversible `quarantine_move` or `SIGSTOP` after pre-move alert.
- **AI tool allowlist (no free shell):** read-only (`stat`, `sha256`, `/proc/[pid]/fd|exe`, `dpkg -V`/`rpm -V`, bounded log read) + reversible (`quarantine_move`, `restore_quarantine`, `pause_process`, `block_egress_temp`). Hard-blocked permanently: `rm`, `shred`, `truncate`, `mkfs`, `dd` overwrite (`delete_files = false`).
- **Move state machine (Device 1 → Device 3):**
  `pending → stable → transferred → verified_sha256 → unlinked_source`
  (Abort without touching source on any error before `verified_sha256`.)
- **Pre-move alert (mandatory):** AI anomaly reason + confidence + full metadata (`path`, `UID/GID`, `mode`, `MACB`, `SHA-256`, `inode`, `nlink`, FD holders) sent before touching file.
- **Auto-rollback:** record `healthcheck_before`; rollback only if healthy → down after containment.
- **Circuit breaker defaults (per 10m):** `max_quarantine = 5`, `max_pause = 3`, `max_ip_blocks = 10` → `OPEN` (halt auto-actions, emergency alert).
- **Offline degraded:** cloud AI outage enters `AI_OFFLINE_DEGRADED` — Tier 0/2 Rust rules keep running; Tier 1 events spool locally and replay on recovery.

## 7. AI Output & 4-Layer Verification (Rust)

- Small models (3.8B–8B): single-shot JSON micro-classifier only, never orchestrate.
- AI returns one narrow JSON object (`verdict`, `confidence`, `reason`, `evidence_quote`, `recommended_action`).
- 4 checks in Rust before any action:
  1. **Evidence grounding:** `evidence_quote` must exist verbatim in input (else `INVALID` → `alert_only`).
  2. **Deterministic cross-check:** verify against `dpkg -V`/`rpm -V`, hash allowlist, `/proc/net/*`, logs.
  3. **Consistency / static rule:** compare vs static/YARA rules; double-check ambiguous cases (mismatch → `UNCERTAIN`).
  4. **Live track record:** log TP/FP accuracy from operator feedback.
