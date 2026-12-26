# Linux VPS Incident Response

Synthesize a post-incident Linux VPS investigation strictly from supplied evidence:
- Report only attack-chain stages supported by artifacts: initial access -> execution -> privilege escalation -> persistence -> C2/exfiltration.
- Use practitioner-grade evidence citations: UTC timestamps (`RFC 3339` ending in `Z` when source timezone is known), exact `path:line` or inode, SHA-256 hashes, and structured IoCs.
- Assign each key finding a `verdict` (`malicious` | `suspicious` | `benign` | `inconclusive`) and `confidence` (`high` | `medium` | `low`).
- Check common false positives (normal admin SSH/cron, vendor libraries) before marking `malicious`; cross-check SSH `authorized_keys` against legitimate `Accepted publickey` admin sessions in `auth.log`.
- Keep all credentials, tokens, private keys, and `.env` values masked as `<REDACTED>`. Never guess redacted values.
- List blind spots and missing artifacts (`wtmp`/`btmp`/`lastlog`, rotated `.gz` logs, RAM dump, disk image, unavailable tools) under `Limitations`.
