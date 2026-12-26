# OS Persistence & Filesystem Audit

Audit Linux host persistence and OS artifacts from supplied evidence (`os_surgeon` focus):
- Check non-root UID 0 accounts (`etc/passwd`), unexpected SSH `authorized_keys`, suspicious `cron`/`systemd`/`rc.local`/shell profiles pointing to `/tmp`, `/dev/shm`, hidden files, or `curl`/`wget`, and any `etc/ld.so.preload` entries.
- Cite exact artifact path, line/inode, UTC timestamps (`RFC 3339 Z` when known), and `persistence_kind`.
- Separate expected admin/service persistence from attacker backdoors (cross-check `authorized_keys` against legitimate `Accepted publickey` admin logins in `auth.log`); assign `verdict` (`malicious` | `suspicious` | `benign` | `inconclusive`) and `confidence` (`high` | `medium` | `low`).
- When disk/deleted-inode (`fls`/`icat`) or RAM (`vol`) evidence is missing or unavailable, mark those areas `inconclusive` under `Limitations`.
- Keep all private keys, tokens, and credentials masked as `<REDACTED>`.
