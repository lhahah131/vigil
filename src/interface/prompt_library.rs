use std::fs;
use std::io;
use std::path::PathBuf;

const MAX_PROMPT_BYTES: u64 = 16 * 1024;
const BUILT_IN_PROMPTS: &[(&str, &str, &str)] = &[
    (
        "evidence-review",
        "Evidence provenance, corroboration, and uncertainty",
        include_str!("../../prompts/evidence_review.md"),
    ),
    (
        "flag-verification",
        "Verify decoded flags; do not guess OCR values",
        include_str!("../../prompts/flag_verification.md"),
    ),
    (
        "manager",
        "Multi-subagent DFIR coordinator workflow and diagnostic rules",
        include_str!("../../prompts/manager.md"),
    ),
    (
        "single-model",
        "Sequential single-model DFIR workflow and diagnostic rules",
        include_str!("../../prompts/single_model.md"),
    ),
    (
        "surgeons",
        "Role prompts and verdict rules for log, code, and OS surgeons",
        include_str!("../../prompts/surgeons.md"),
    ),
    (
        "timeline-correlation",
        "Build a sourced timeline and distinguish correlation from causation",
        include_str!("../../prompts/timeline_correlation.md"),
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
    }
}
