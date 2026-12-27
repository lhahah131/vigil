# Deep System Dissection & Pattern Verification (`deep_dive`)

Load this guide **only during `deep_dive`** after `get_delta_findings` returns triage leads.

## 1. Red-Team Entry Vector Verification
For every suspicious pattern found in `triage`, test whether an actual vulnerability or entry path was exploited:
- **SSH / Auth Entry (`log_surgeon`):**
  - Correlate `log_sshfailedauth` bursts with any subsequent `log_sshacceptedauth` from the same IP or subnet.
  - Check if `log_privilegeescalation` (`sudo`/`su`) occurred immediately after login.
- **Web / Code Entry (`code_surgeon`):**
  - Use `deep_inspect` with `ref_finding_id` on flagged files in `var/www`, `tmp`, `dev/shm`, or `opt`.
  - Confirm whether `eval(`, `base64_decode(`, `shell_exec(`, or `/dev/tcp/` is an active webshell/backdoor versus benign application code, and record its SHA-256.
- **Persistence & System Dissection (`os_surgeon`):**
  - Inspect flagged `etc/cron.d/*`, `etc/systemd/system/*.service`, `authorized_keys`, `etc/ld.so.preload`, and UID `0` entries in `etc/passwd`.
  - Trace whether any persistence command points back to a file discovered by `code_surgeon` or a timestamp matching `log_surgeon`.

## 2. Verification Rules
- Always pass `case_id`, `role`, a valid `ref_finding_id` from `get_delta_findings`, and an explicit `action` (`"read_file"`, `"yara_scan"`, `"fls_list"`, `"icat_extract"`, `"vol_pslist"`, `"vol_netscan"`, or `"vol_bash"`) to `deep_inspect`.
- If an external tool is `unavailable`, fall back to `action: "read_file"` for text artifacts and record the limitation in the report.
- Distinguish clearly between **Confirmed** (direct artifact + timestamp/IoC proof), **Suspected** (partial indicator), and **False Positive** (benign match).
- Stop dissecting once the entry vector, execution chain, and persistence mechanisms are established or when `budget_remaining` drops to 20% of `max_calls`.

## 3. Malware / Ransomware Binary Reverse Engineering
When `vigil` locates a suspicious compiled binary, ransomware dropper, or encrypted payload that requires deeper reverse engineering:
1. Record the artifact's **path, SHA-256, `finding_id`, and UTC timestamp** from `vigil`.
2. Inspect the sample copy in an isolated environment using `strings`, `objdump`, `r2` (`radare2`), `binwalk`, or an operator-approved read-only script to analyze encryption routines, strings, or C2 indicators.
3. Merge the verified findings back into the `synthesis` report alongside `vigil`'s UTC timeline.
