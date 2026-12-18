# Linux VPS Attack Patterns (Red/Blue Reference)

Use this checklist to form hypotheses during `triage` and verify them with `deep_inspect` in `deep_dive`:

| Tactic | Common Artifacts / Patterns | Primary `vigil` Surgeon |
|---|---|---|
| **Initial Access** | SSH brute-force / accepted login from anomalous IP (`var/log/auth.log`, `secure`), web exploit requests (`../`, `union select`, `cmd=`) | `log_surgeon` |
| **Execution / Webshells** | PHP/script payloads (`eval(`, `base64_decode(`, `shell_exec(`, `passthru(`, `proc_open(`), `/dev/tcp/`, `nc -e`, `pty.spawn(` in `var/www`, `tmp`, `dev/shm`, `opt` | `code_surgeon` |
| **Persistence** | Unauthorized `etc/crontab`, `etc/cron.d/*`, `var/spool/cron/crontabs/*`, `systemd` `ExecStart=`, `etc/rc.local`, `authorized_keys` | `os_surgeon` |
| **Privilege Escalation** | Unexpected `sudo:` / `su` root sessions (`log_surgeon`), non-root UID `0` entries in `etc/passwd` (`os_surgeon`) | `log_surgeon` + `os_surgeon` |
| **Defense Evasion** | `etc/ld.so.preload` hijacking, hidden scripts in `/tmp` or `/dev/shm` | `os_surgeon` + `code_surgeon` |
| **Network & C2** | `ss`/`netstat` dumps, `iptables`/`ufw` rules, `etc/hosts`, `etc/resolv.conf`, outbound exfiltration indicators | `os_surgeon` + `log_surgeon` |
| **User Activity & History** | `.bash_history`, `.zsh_history`, `lastlog`, `wtmp`/`btmp`, recently modified files | `log_surgeon` + `os_surgeon` |
| **Filesystem & Deleted Files** | Timestomping, deleted inode recovery (`deep_inspect` action: `fls_list`, `icat_extract`) | `os_surgeon` |
| **Memory (RAM)** | Hidden processes, memory sockets, RAM bash history (`deep_inspect` action: `vol_pslist`, `vol_netscan`, `vol_bash`) | `os_surgeon` |
| **Services & Containers** | Nginx/Apache configs, database logs, Docker/container artifacts & volumes | `code_surgeon` + `log_surgeon` |
