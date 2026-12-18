# Final Technical Report Template (`synthesis`)

Load this template **only during `synthesis`** after `export_utc_timeline` completes.

```markdown
## 1. Incident Summary
- **Case ID:** `<case_id>`
- **Verdict:** Confirmed Compromise / Suspected / No Confirmed Malicious Activity
- **Suspected Entry Vector (Red-Team Hypothesis -> Verification):** <e.g., SSH credential compromise / PHP webshell upload — Confirmed via FND-001, FND-002>

## 2. Evidence & Chain of Custody
- **Artifact ID:** `<artifact_id>`
- **Source SHA-256:** `<64-hex>`
- **Exported UTC Timeline:** `<workspace/exports/...>`

## 3. Correlated UTC Timeline
| Timestamp (UTC) | Finding ID | Role | Event / Artifact |
|---|---|---|---|
| `YYYY-MM-DDTHH:MM:SSZ` | `FND-001` | `log_surgeon` | Brief technical summary |

## 4. Verified IoCs & MITRE ATT&CK Mapping
| Type | Value | Artifact Path / Line | MITRE Tactic |
|---|---|---|---|
| IP / File SHA-256 / User | `<value>` | `<path:line>` | Initial Access / Execution / Persistence / PrivEsc |

## 5. Tool Capabilities & Limitations
- Explicitly list any `unavailable` external tools (`yara`, `fls`, `icat`, `vol`) or truncated scans so uninspected areas remain transparent.
```
