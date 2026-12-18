# External Security & DFIR Skill References

Lightweight index of external skill repositories for Linux VPS DFIR, code auditing, and SecOps correlation. Fetch specific skills on demand rather than cloning entire repositories to disk.

| Repository | Focus Area | Mapped `vigil` Role / Phase |
|---|---|---|
| `https://github.com/mukul975/Anthropic-Cybersecurity-Skills.git` | MITRE ATT&CK, NIST CSF, D3FEND, Linux defense | `manager` (`synthesis` tactic mapping) |
| `https://github.com/mukul975/ThreatSwarm` | Threat hunting & multi-agent security workflows | `manager` + `log_surgeon` (`triage` / `deep_dive`) |
| `https://github.com/AgentSecOps/SecOpsAgentKit.git` | SecOps incident response & log/alert triage | `log_surgeon` + `os_surgeon` (`triage`) |
| `https://github.com/elementalsouls/Claude-BugHunter` | Vulnerability & exploit pattern hunting | `code_surgeon` (`deep_dive` code inspection) |
| `https://github.com/trailofbits/skills-curated.git` | Security code review & static analysis patterns | `code_surgeon` (`deep_dive` payload/script audit) |
| `https://github.com/TerminalSkills/skills.git` | Terminal & Linux CLI operational workflows | `os_surgeon` + `log_surgeon` |
| `https://github.com/agent-skills-hub/agent-skills-hub.git` | General agent skill catalog | `manager` (on-demand lookup) |
| `https://github.com/morluto/rea.git` | Reverse engineering & malware/ransomware binary analysis (hand-off companion) | `code_surgeon` (`deep_dive` binary hand-off) |

## Usage Rules
- Always keep `vigil` **read-only** against evidence; use Red Team / BugHunter patterns strictly for **detection and hypothesis verification**, never for live exploitation.
- Verify repository license terms before copying any code or rules into the workspace.
