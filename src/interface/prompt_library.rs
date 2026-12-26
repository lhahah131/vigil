use std::fs;
use std::io;
use std::path::PathBuf;

const MAX_PROMPT_BYTES: u64 = 16 * 1024;
const MCP_ONLY_PROMPTS: &[&str] = &["manager", "single-model", "surgeons"];
const BUILT_IN_PROMPTS: &[(&str, &str, &str)] = &[
    (
        "evidence-review",
        "Evidence provenance, corroboration, and uncertainty",
        include_str!("../../prompts/tasks/evidence_review.md"),
    ),
    (
        "flag-verification",
        "Verify decoded flags; do not guess OCR values",
        include_str!("../../prompts/tasks/flag_verification.md"),
    ),
    (
        "log-triage",
        "Linux auth, web, and syslog anomaly triage (log_surgeon)",
        include_str!("../../prompts/tasks/log_triage.md"),
    ),
    (
        "malware-triage",
        "Scripts, webshells, and binary artifact triage (code_surgeon)",
        include_str!("../../prompts/tasks/malware_triage.md"),
    ),
    (
        "manager",
        "Multi-subagent DFIR coordinator workflow and diagnostic rules",
        include_str!("../../prompts/mcp/manager.md"),
    ),
    (
        "persistence-audit",
        "Linux persistence, UID-0, and OS artifact audit (os_surgeon)",
        include_str!("../../prompts/tasks/persistence_audit.md"),
    ),
    (
        "single-model",
        "Sequential single-model DFIR workflow and diagnostic rules",
        include_str!("../../prompts/mcp/single_model.md"),
    ),
    (
        "surgeons",
        "Role prompts and verdict rules for log, code, and OS surgeons",
        include_str!("../../prompts/mcp/surgeons.md"),
    ),
    (
        "timeline-correlation",
        "Build a sourced timeline and distinguish correlation from causation",
        include_str!("../../prompts/tasks/timeline_correlation.md"),
    ),
    (
        "vps-ir",
        "Real-world Linux VPS post-incident attack chain and IoC synthesis",
        include_str!("../../prompts/tasks/vps_ir.md"),
    ),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PromptInfo {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PromptTemplate {
    pub name: String,
    pub content: String,
}

pub(crate) fn custom_prompt_directory() -> Option<PathBuf> {
    dirs::config_dir().map(|directory| directory.join("vps-forensic-mcp").join("prompts"))
}

pub(crate) fn list_prompts() -> io::Result<Vec<PromptInfo>> {
    let mut prompts: Vec<PromptInfo> = BUILT_IN_PROMPTS
        .iter()
        .map(|(name, description, _)| PromptInfo {
            name: (*name).to_string(),
            description: (*description).to_string(),
        })
        .collect();

    if let Some(directory) = custom_prompt_directory() {
        match fs::read_dir(&directory) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    let path = entry.path();
                    if !entry.file_type()?.is_file()
                        || path.extension().and_then(|ext| ext.to_str()) != Some("md")
                    {
                        continue;
                    }
                    let Some(name) = path.file_stem().and_then(|stem| stem.to_str()) else {
                        continue;
                    };
                    if !is_valid_prompt_name(name)
                        || BUILT_IN_PROMPTS
                            .iter()
                            .any(|(builtin, _, _)| *builtin == name)
                    {
                        continue;
                    }
                    prompts.push(PromptInfo {
                        name: name.to_string(),
                        description: "Custom Markdown prompt".to_string(),
                    });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }

    prompts.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(prompts)
}

pub(crate) fn list_tui_prompts() -> io::Result<Vec<PromptInfo>> {
    Ok(list_prompts()?
        .into_iter()
        .filter(|prompt| !MCP_ONLY_PROMPTS.contains(&prompt.name.as_str()))
        .collect())
}

pub(crate) fn load_tui_prompt(name: &str) -> io::Result<PromptTemplate> {
    if MCP_ONLY_PROMPTS.contains(&name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("prompt '{name}' is for MCP/plugin workflows; use /prompt to see TUI tags"),
        ));
    }
    load_prompt(name)
}

pub(crate) fn load_prompt(name: &str) -> io::Result<PromptTemplate> {
    if !is_valid_prompt_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "prompt name may contain only ASCII letters, digits, hyphens, and underscores",
        ));
    }

    if let Some((_, _, content)) = BUILT_IN_PROMPTS
        .iter()
        .find(|(builtin, _, _)| *builtin == name)
    {
        return Ok(PromptTemplate {
            name: name.to_string(),
            content: (*content).to_string(),
        });
    }

    let directory = custom_prompt_directory().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "user config directory is unavailable",
        )
    })?;
    let path = directory.join(format!("{name}.md"));
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "custom prompt must be a regular, non-symlink Markdown file",
        ));
    }
    if metadata.len() > MAX_PROMPT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("prompt exceeds the {} KiB limit", MAX_PROMPT_BYTES / 1024),
        ));
    }
    let content = fs::read_to_string(&path)?;
    if content.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "prompt file is empty",
        ));
    }

    Ok(PromptTemplate {
        name: name.to_string(),
        content,
    })
}

fn is_valid_prompt_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_prompts_are_listed_and_loaded_only_by_name() {
        let names: Vec<String> = list_prompts()
            .unwrap()
            .into_iter()
            .map(|prompt| prompt.name)
            .collect();
        assert!(names.contains(&"evidence-review".to_string()));
        assert!(names.contains(&"flag-verification".to_string()));
        assert!(names.contains(&"log-triage".to_string()));
        assert!(names.contains(&"malware-triage".to_string()));
        assert!(names.contains(&"persistence-audit".to_string()));
        assert!(names.contains(&"vps-ir".to_string()));
        assert!(names.contains(&"manager".to_string()));
        assert!(names.contains(&"single-model".to_string()));
        assert!(names.contains(&"surgeons".to_string()));
        assert!(names.contains(&"timeline-correlation".to_string()));

        let prompt = load_prompt("flag-verification").unwrap();
        assert!(prompt.content.contains("Do not guess"));
    }

    #[test]
    fn rejects_prompt_names_that_could_escape_the_prompt_directory() {
        assert!(load_prompt("../secrets").is_err());
        assert!(load_prompt("flag-verification").is_ok());
        assert!(load_tui_prompt("flag-verification").is_ok());
        assert!(load_tui_prompt("manager").is_err());
        assert!(load_tui_prompt("single-model").is_err());
        assert!(load_tui_prompt("surgeons").is_err());
        let tui_names: Vec<String> = list_tui_prompts()
            .unwrap()
            .into_iter()
            .map(|prompt| prompt.name)
            .collect();
        assert!(tui_names.contains(&"flag-verification".to_string()));
        assert!(tui_names.contains(&"vps-ir".to_string()));
        assert!(tui_names.contains(&"log-triage".to_string()));
        assert!(tui_names.contains(&"malware-triage".to_string()));
        assert!(tui_names.contains(&"persistence-audit".to_string()));
        assert!(!tui_names.contains(&"manager".to_string()));
    }
}
