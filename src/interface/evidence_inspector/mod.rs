mod describe;
mod relevance;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::core::case_state::CaseState;
use crate::core::findings::redact_secrets;
use crate::tools::capability::CapabilitiesReport;

pub(crate) use super::binary_inspect::clear_binary_inspect_cache;
use super::binary_inspect::RequestedBinaryTools;
pub(crate) use super::tool_installer::{
    collect_recommended_tools_from_reply, extract_python_script_from_reply, install_catalog_tool,
    install_operator_target, resolve_pending_tools, run_operator_approved_script,
};
use describe::{describe_evidence_file, read_file_bounded};
use relevance::{clip_head_tail, evidence_priority, extract_prompt_keywords, prompt_relevance_score};
#[cfg(test)]
pub(crate) use describe::{detect_magic_type, detect_trailing_payload};

const MAX_INSPECT_READ_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct PendingToolRequest {
    pub bin: &'static str,
    pub apt_pkg: &'static str,
    pub reason: String,
}


pub(crate) fn read_case_evidence_preview_for_prompt(
    vault_root: &Path,
    case: &CaseState,
    prompt: &str,
    max_files: usize,
    max_total_bytes: usize,
) -> (Option<String>, Vec<PendingToolRequest>, Vec<String>) {
    let mut seen = HashSet::new();
    let mut roots: Vec<(Option<&str>, PathBuf)> = Vec::new();
    for entry in &case.evidence_manifest {
        let extracted = vault_root.join(&case.case_id).join(&entry.extracted_dir);
        if seen.insert(extracted.clone()) {
            roots.push((Some(entry.artifact_id.as_str()), extracted));
        }
    }
    read_evidence_roots_preview_for_prompt(&roots, prompt, max_files, max_total_bytes)
}

fn read_evidence_roots_preview_for_prompt(
    roots: &[(Option<&str>, PathBuf)],
    prompt: &str,
    max_files: usize,
    max_total_bytes: usize,
) -> (Option<String>, Vec<PendingToolRequest>, Vec<String>) {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let mut pending = Vec::new();
    let prefix_artifacts = roots.len() > 1;
    for (artifact_id, dir) in roots {
        let mut root_files = Vec::new();
        collect_files_sorted(dir, &mut root_files);
        for path in root_files {
            let rel = path
                .strip_prefix(dir)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            let display_rel = if prefix_artifacts && let Some(id) = artifact_id {
                format!("{id}/{rel}")
            } else {
                rel
            };
            entries.push((display_rel, path));
        }
    }
    if entries.is_empty() {
        return (None, pending, Vec::new());
    }

    let keywords = extract_prompt_keywords(prompt);
    entries.sort_by_key(|(display_rel, p)| {
        let score = prompt_relevance_score(display_rel, &keywords);
        (
            std::cmp::Reverse(score),
            evidence_priority(p),
            display_rel.clone(),
        )
    });

    let requested_tools = RequestedBinaryTools::from_prompt(prompt);
    let mut out = String::new();
    let mut loaded_names = Vec::new();
    let mut remaining = max_total_bytes;
    let total_files = entries.len();
    let target_count = total_files.min(max_files).max(1);
    let per_file_cap = (max_total_bytes / target_count).max(1200);
    let mut shown = 0usize;
    let mut truncated = false;
    for (rel, path) in entries.into_iter().take(max_files) {
        if remaining == 0 {
            truncated = true;
            break;
        }
        let Ok((bytes, total_size)) = read_file_bounded(&path, MAX_INSPECT_READ_BYTES) else {
            continue;
        };
        let file_budget = remaining.min(per_file_cap);
        let body = redact_secrets(&describe_evidence_file(
            &path,
            &bytes,
            total_size,
            file_budget.max(4096),
            requested_tools,
            &mut pending,
        ));
        let snippet = if body.len() <= file_budget {
            body
        } else {
            truncated = true;
            clip_head_tail(&body, file_budget)
        };
        out.push_str(&format!("--- {rel} ---\n{snippet}\n"));
        remaining = remaining.saturating_sub(snippet.len());
        loaded_names.push(rel);
        shown += 1;
    }
    if total_files > shown {
        truncated = true;
    }
    if truncated {
        out.push_str(&format!(
            "[TRUNCATED: showed {shown}/{total_files} file(s) within {max_total_bytes} byte preview budget — use targeted deep_inspect for low-and-slow or remaining artifacts]\n"
        ));
    }
    let text = if out.is_empty() { None } else { Some(out) };
    (text, pending, loaded_names)
}


pub(super) fn find_tool_path(program: &str) -> Option<PathBuf> {
    CapabilitiesReport::detect_optional(program)
        .executable_path()
        .map(Path::to_path_buf)
}

pub(super) fn tool_exists(program: &str) -> bool {
    find_tool_path(program).is_some()
}


fn collect_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    items.sort();
    for path in items {
        if path.is_dir() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if matches!(
                name.as_str(),
                ".venv" | "venv" | "node_modules" | "__pycache__" | ".git"
            ) {
                continue;
            }
            collect_files_sorted(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

