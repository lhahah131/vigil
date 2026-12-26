# Log & Network Anomaly Triage

Analyze Linux authentication, web/proxy, and system logs from supplied evidence (`log_surgeon` focus):
- Distinguish scanner/brute-force noise from compromise (failed logins followed by `Accepted`, new source IP, unusual hour, or immediate `sudo`/`su` to root).
- Flag suspicious web payloads (`cmd=`, `../`, `union select`, `curl`/`wget` piped to shell) and separate them from normal automation/health checks.
- Fold repetitive events into counts, representative line ranges, attacker IPs, usernames, and UTC windows (`RFC 3339 Z` when timezone is known).
- Assign `verdict` (`malicious` | `suspicious` | `benign` | `inconclusive`) and `confidence` (`high` | `medium` | `low`).
- Never invent missing log intervals or treat absent logs as clean. Mask secrets as `<REDACTED>`.
