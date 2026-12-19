# Data Schema and JSON Contracts

This document defines the shared contracts for case state, MCP tools, and terminal configuration. All timestamps must use RFC 3339 UTC (with a trailing `Z`). Phase, mode, role, and status values must be restricted enums, not arbitrary strings.

## `case_state.json`

Representative example (hash and finding values are illustrative):

```json
{
  "case_id": "CASE-2026-001",
  "created_at_utc": "2026-12-16T15:00:00Z",
  "execution_mode": "auto",
  "current_phase": "triage",
  "tool_budget": {
    "max_calls": 15,
    "used_calls": 2
  },
  "evidence_manifest": [
    {
      "artifact_id": "ART-01",
      "source_path": "evidence/uac-vps01.tar.gz",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "extracted_dir": "workspace/extracted/ART-01"
    }
  ],
  "role_status": {
    "manager": { "status": "active", "mesh_ack": true },
    "log_surgeon": { "status": "completed", "mesh_ack": true },
    "code_surgeon": { "status": "pending", "mesh_ack": false },
    "os_surgeon": { "status": "pending", "mesh_ack": false }
  },
  "findings": [
    {
      "finding_id": "FND-001",
      "reported_by": "log_surgeon",
      "timestamp_utc": "2026-12-16T08:14:22Z",
      "category": "network_anomaly",
      "fingerprint": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "summary": "SSH authentication anomaly; see the referenced artifact and line range.",
      "ioc": {
        "ip": "192.0.2.10",
        "path": "/var/log/auth.log",
        "line_range": "1420-1833"
      },
      "seen_by_manager": false
    }
  ]
}
```

### Structure and validation

- `execution_mode`: `auto | manual`.
- `current_phase`: `init | triage | deep_dive | synthesis`.
- `tool_budget.max_calls`: positive integer; `used_calls`: non-negative integer that must not exceed `max_calls`.
- `evidence_manifest[]`: `artifact_id`, `source_path`, a 64-character hexadecimal SHA-256, and `extracted_dir`. `source_path` records the canonical source location and must be validated as a read-only evidence path; `extracted_dir` must be a normalized relative path within the case workspace.
- `role_status`: must include `manager`, `log_surgeon`, `code_surgeon`, and `os_surgeon`. `status`: `pending | active | completed | failed`; `mesh_ack`: boolean.
- `findings[]`: `finding_id`, `reported_by` (one of the roles), UTC timestamp, `category`, stable fingerprint, summary, structured `ioc` object, and `seen_by_manager`.
- All Rust state structs must use `Serialize`/`Deserialize` and `#[serde(deny_unknown_fields)]`. Domain validation is still required after deserialization.

## MCP tool contracts

All requests must include `case_id`, except for `session_handshake` and `mesh_ping`. Implementations may use JSON objects or structured MCP parameters, but field names and semantics must remain consistent.

| Tool | Allowed phase | Required parameters | Purpose |
|---|---|---|---|
| `session_handshake` | `init` | `role` | Starts or declares a session role; returns capabilities and initial health-check results. |
| `mesh_ping` | `init` | `from_role`, `to_role` | Tests communication between roles and records the acknowledgement. |
| `init_case` | `init` | `case_id`, `archive_path`, `mode` | Creates case state, hashes the source, validates the archive, and extracts it safely. |
| `run_triage_scan` | `triage` | `case_id`, `target_role` | Runs initial checks appropriate to the role and available capabilities. |
| `deep_inspect` | `deep_dive` | `case_id`, `ref_finding_id`, `action` | Performs follow-up inspection anchored to an existing finding. `filter` is optional and must be constrained. |
| `get_delta_findings` | `triage`, `deep_dive`, `synthesis` | `case_id`, `role` | Retrieves new findings not yet seen by the Manager. |
| `export_utc_timeline` | `synthesis` | `case_id`, `format` | Exports validated findings sorted by `timestamp_utc` as a timeline in `json` or `csv` format. |

Additional tools (for example, timeline export) must be added to the state-machine allowlist and documented before use. Every call must pass `validate_tool_access` and budget checks before causing side effects.

### Standard output

```json
{
  "status": "ok",
  "phase": "triage",
  "budget_remaining": 13,
  "new_findings_count": 1,
  "data": [],
  "next_recommended_action": {
    "role": "code_surgeon",
    "tool": "deep_inspect",
    "reason": "FND-001 requires inspection of the related artifact."
  }
}
```

- `status`: `ok | error | partial`; use `partial` only when a safe partial result is available and the limitation is explained.
- `phase`: the state phase after a successful operation.
- `budget_remaining`: `max_calls - used_calls`; if an error occurs before budget consumption, the value remains unchanged.
- `new_findings_count`: number of new findings generated or returned by the operation.
- `data`: structured results; do not return unbounded evidence dumps.
- `next_recommended_action`: a recommendation object or `null`.
- Errors must use the same standard envelope and include `error.code`, `error.message`, and `error.allowed_tools` when a guardrail rejects the request. Do not return an empty successful `data` value to conceal a failure.

## `config.toml`

All fields below are optional unless otherwise specified. Use safe defaults when no configuration is provided.

```toml
[tools]
yara = ""
fls = ""
vol = ""

[orchestrator]
default_mode = "manual"
models = []

[orchestrator.tool_budget]
max_calls = 15

[sandbox]
mode = "native"
max_extract_files = 10000
max_extract_mb = 5120
subprocess_timeout_secs = 120
```

- The default file location is the operating system's user config directory under `vps-forensic-mcp/config.toml`. If it is absent, built-in defaults are used. An explicitly requested config file that cannot be read produces an error.
- An empty binary path means search PATH using the platform-native name, including `.exe` on Windows. A configured path must be verified as an executable file when capability detection is implemented.
- `models` is an optional list of objects with `name`, `provider` (`api` or `ollama`), and `model`; optional fields are `endpoint` and `api_key_env`. Store environment-variable names for credentials, never secret values. Example: `{ name = "local", provider = "ollama", model = "llama3", endpoint = "http://127.0.0.1:11434" }`.
- `sandbox.mode`: `native | docker`; Docker remains optional and is not required for MVP workflows.
- The tool budget, extraction limits, and subprocess timeout must be greater than zero. Unknown fields, malformed values, embedded endpoint credentials, and invalid environment-variable names produce configuration errors rather than silent fallbacks.

## UTC timeline export

- `export_utc_timeline.format`: `json | csv` (restricted enum).
- This tool reads only the `findings` array in `case_state.json` (it does not read or modify raw evidence) and writes the export to the corresponding case's `workspace/exports/` directory.
- Define the tool-budget policy explicitly. Timeline export may use a lightweight budget charge or zero exploratory-tool budget so the final report can still be exported after the exploration budget is exhausted.

```json
{
  "status": "ok",
  "phase": "synthesis",
  "budget_remaining": 0,
  "new_findings_count": 0,
  "data": {
    "export_path": "workspace/exports/CASE-2026-001-timeline.json",
    "format": "json",
    "total_events": 4,
    "time_range_utc": {
      "start": "2026-12-16T08:14:22Z",
      "end": "2026-12-16T09:02:11Z"
    }
  },
  "next_recommended_action": null
}

[sandbox]
mode = "native"            # "native" (MVP default) | "docker" (optional post-MVP)
max_extract_files = 10000
max_extract_mb = 5120
subprocess_timeout_secs = 120